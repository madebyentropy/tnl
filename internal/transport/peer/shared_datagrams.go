package peer

import (
	"context"
	"crypto/subtle"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

const (
	sharedMaxPeers     = 64
	sharedQueuePerPeer = 16
	sharedGlobalQueue  = 256
)

// PairBinding is supplied by the role owner after authenticating an exact pair,
// delivery generation, direction, and path. the identifier alone is never a service grant.
type PairBinding struct {
	Delivery   tunnelv1.PeerDelivery
	Key        [32]byte
	Role       uint8
	Path       uint8
	service    bool
	forwarding bool
	// AdmitPacket is an optional role-owned admission fence. it runs before
	// queueing with only the header (nil payload). callbacks must be nonblocking,
	// concurrency-safe, and never call back into this session.
	AdmitPacket   func(tunnelv1.PeerPacket) bool
	ObservePacket PacketObserver
}

func (b PairBinding) valid() bool {
	return b.Delivery.Valid() && b.Key != [32]byte{} && b.Role <= 1 && b.Path <= RelayB
}

func (b PairBinding) authentic(frame []byte, sender uint8) bool {
	p, valid := b.packet(frame, sender)
	return valid && b.admit(p)
}

func (b PairBinding) admit(p tunnelv1.PeerPacket) bool {
	// admission needs only the authenticated header. a callback must not
	// change bytes that another owner has already signed or verified.
	p.Payload = nil
	return b.AdmitPacket == nil || b.AdmitPacket(p)
}

func (b PairBinding) packet(frame []byte, sender uint8) (tunnelv1.PeerPacket, bool) {
	p, err := tunnelv1.ParseRelayPeerPacket(frame)
	// only endpoints possess the session key. relays check the authenticated
	// envelope, shape, direction, revision, and replay, never the inner MAC.
	generation := b.Delivery.Generation
	if b.service {
		// repairs advance the outer revision, not the established inner peer.
		generation = 1
	}
	return p, err == nil && p.Sender == sender && p.Path == b.Path && p.BindingGeneration == generation
}

type sharedPeer struct {
	binding     PairBinding
	auth        tunnelv1.PeerDeliveryAuth
	receiveAuth tunnelv1.PeerDeliveryAuth
	ctx         context.Context
	cancel      context.CancelFunc
	in          chan incomingDatagram
	destination *CarrierSlot
	out         []*deliveryDatagram
	done        chan struct{}
	drops       uint64
	tooLarge    atomic.Uint64
	pacer       *packetPacer
	replay      replayWindow
	submitting  sync.WaitGroup
	drained     chan struct{}
	writeErr    error // read after submitting.Wait
}

// DatagramEnvelope is proof of a checked UDP delivery MAC. the frame borrows
// this storage until Release. only the shared reader can supply the proof;
// a relay wrapper may inspect but must not modify the frame.
type DatagramEnvelope struct {
	source *sharedPeer
	wire   []byte
	record *muxsession.DatagramBuffer
}

func (e DatagramEnvelope) Release() { e.record.Release() }

type incomingDatagram struct {
	envelope DatagramEnvelope
	revision carrierRevision
}

func (e DatagramEnvelope) matches(dst PairBinding, frame []byte) bool {
	if e.source == nil || len(frame) == 0 || len(frame)+tunnelv1.PeerDeliveryHeaderBytes+tunnelv1.PeerDeliveryTagBytes != len(e.wire) || &frame[0] != &e.wire[tunnelv1.PeerDeliveryHeaderBytes] {
		return false
	}
	src := e.source.binding
	return src.Delivery == dst.Delivery && src.service == dst.service && src.Role != dst.Role &&
		src.Path == dst.Path && subtle.ConstantTimeCompare(src.Key[:], dst.Key[:]) == 1
}

// each accepted envelope belongs to its queue until the writer takes it.
// retirement can release queued entries, never the writer's in-flight entry.
type deliveryDatagram struct {
	data  [tunnelv1.MaxWholeRelayBytes]byte
	n     int
	kind  tunnelv1.PeerPacketKind
	until time.Time
}

func (d *deliveryDatagram) observe(p *sharedPeer, stage PacketStage) {
	if observe := p.binding.ObservePacket; observe != nil {
		observe(PacketEvent{RelayUDP, stage, d.kind, d.n - tunnelv1.PeerDeliveryHeaderBytes - tunnelv1.PeerDeliveryTagBytes - tunnelv1.PeerPacketOverhead})
	}
}

var deliveryDatagrams = sync.Pool{New: func() any { return new(deliveryDatagram) }}

func (p *sharedPeer) discardQueues() {
	for _, frame := range p.out {
		frame.observe(p, SendDropped)
		deliveryDatagrams.Put(frame)
	}
	p.out = nil
	// the session lock excludes new admissions. an entered receiver may
	// already own one record, which stays live until that reader finishes.
	for {
		select {
		case frame := <-p.in:
			frame.envelope.Release()
		default:
			return
		}
	}
}

// replayWindow accepts two fragments of one sequence once, in any order,
// while bounding out-of-order delivery independently for each registration.
type replayWindow struct {
	highest   uint64
	sequence  [64]uint64
	fragments [64]uint8
	revision  [64]carrierRevision
}

func (w *replayWindow) accept(frame []byte) bool {
	return w.acceptRevision(frame, carrierRevision{})
}

// the first fragment binds its sequence to one local carrier revision.
// a handoff never resets sequence history or admits the tail of an old packet.
func (w *replayWindow) acceptRevision(frame []byte, revision carrierRevision) bool {
	p, err := tunnelv1.ParseRelayPeerPacket(frame)
	return err == nil && w.acceptPacket(p, revision)
}

func (w *replayWindow) acceptPacket(p tunnelv1.PeerPacket, revision carrierRevision) bool {
	if p.Sequence < w.highest && w.highest-p.Sequence >= uint64(len(w.sequence)) {
		return false
	}
	w.highest = max(w.highest, p.Sequence)
	slot := p.Sequence % uint64(len(w.sequence))
	if w.sequence[slot] != p.Sequence {
		w.sequence[slot], w.fragments[slot] = p.Sequence, 0
		w.revision[slot] = revision
	}
	if w.revision[slot] != revision {
		return false
	}
	bit := uint8(1 << p.Fragment)
	if len(p.Payload) == int(p.Total) {
		// one whole packet consumes both fragment positions.
		bit = 3
	}
	if w.fragments[slot]&bit != 0 {
		return false
	}
	w.fragments[slot] |= bit
	return true
}

// SharedDatagrams borrows the management session's protected UDP registration.
// it owns the only reader and joins its workers before returning the session.
type SharedDatagrams struct {
	conn   muxsession.DatagramSession
	outer  muxsession.Session
	ctx    context.Context
	cancel context.CancelFunc
	// the single reader can authenticate and admit a packet independently
	// of the output scheduler. changing registrations takes both locks,
	// always input before output. either lock protects a lookup in peers.
	inputMu        sync.Mutex
	mu             sync.Mutex
	peers          map[[16]byte]*sharedPeer
	lastGeneration map[[16]byte]uint64
	order          []*sharedPeer
	next           int
	queued         int
	sending        *sharedPeer
	peak           int
	drops          uint64
	wake           chan struct{}
	closed         bool
	wait           sync.WaitGroup
	once           sync.Once
	writeErr       error // first independent physical failure, read after wait
}

func NewSharedDatagrams(parent context.Context, conn muxsession.DatagramSession) (*SharedDatagrams, error) {
	return newSharedDatagrams(parent, conn, nil)
}

func newSharedDatagrams(parent context.Context, conn muxsession.DatagramSession, outer muxsession.Session) (*SharedDatagrams, error) {
	if conn == nil || !conn.SupportsDatagrams() {
		return nil, ErrConfiguration
	}
	ctx, cancel := context.WithCancel(parent)
	s := &SharedDatagrams{conn: conn, outer: outer, ctx: ctx, cancel: cancel,
		peers: make(map[[16]byte]*sharedPeer), lastGeneration: make(map[[16]byte]uint64), wake: make(chan struct{}, 1)}
	s.wait.Go(s.readLoop)
	s.wait.Go(s.writeLoop)
	s.wait.Go(func() {
		<-ctx.Done()
		s.inputMu.Lock()
		s.mu.Lock()
		s.closed = true
		for _, p := range s.order {
			p.discardQueues()
			close(p.done)
		}
		s.queued = 0
		s.peers = nil
		s.lastGeneration = nil
		s.order = nil
		s.mu.Unlock()
		s.inputMu.Unlock()
	})
	return s, nil
}

// Register transfers one live carrier to the endpoint. a pair may be replaced
// only with a strictly newer generation. retain tombstones for this borrowed
// session's lifetime so retiring a carrier never permits stale reuse.
func (s *SharedDatagrams) Register(b PairBinding) (Carrier, error) {
	return s.register(b, nil)
}

func (s *SharedDatagrams) register(b PairBinding, destination *CarrierSlot) (forwardingCarrier, error) {
	if !b.valid() {
		return nil, ErrConfiguration
	}
	s.inputMu.Lock()
	defer s.inputMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	id := b.Delivery.Pair
	if (len(s.order) >= sharedMaxPeers && s.peers[id] == nil) || b.Delivery.Generation <= s.lastGeneration[id] {
		return nil, ErrConfiguration
	}
	if old := s.peers[id]; old != nil {
		s.removeLocked(old)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	// one 64 KiB write can arrive in about 56 whole packets before its
	// consumer gets a turn. match the endpoint's bounded input capacity.
	p := &sharedPeer{binding: b, ctx: ctx, cancel: cancel, in: make(chan incomingDatagram, packetQueue), done: make(chan struct{}), destination: destination}
	p.out = make([]*deliveryDatagram, 0, sharedQueuePerPeer)
	p.pacer = newPacketPacer()
	p.auth = tunnelv1.NewRelayDatagramAuth(b.Key)
	p.receiveAuth = tunnelv1.NewRelayDatagramAuth(b.Key)
	if b.service {
		p.auth = p.auth.WithServiceBinding()
		p.receiveAuth = p.receiveAuth.WithServiceBinding()
	}
	s.peers[id] = p
	s.lastGeneration[id] = b.Delivery.Generation
	s.order = append(s.order, p)
	return &SharedDatagramCarrier{owner: s, peer: p}, nil
}

func (s *SharedDatagrams) removeLocked(p *sharedPeer) {
	if s.peers[p.binding.Delivery.Pair] != p {
		return
	}
	delete(s.peers, p.binding.Delivery.Pair)
	p.cancel()
	close(p.done)
	s.queued -= len(p.out)
	p.discardQueues()
	for i, candidate := range s.order {
		if candidate == p {
			s.order = append(s.order[:i], s.order[i+1:]...)
			if i < s.next {
				s.next--
			}
			if s.next >= len(s.order) {
				s.next = 0
			}
			break
		}
	}
}

func (s *SharedDatagrams) readLoop() {
	for {
		data, record, err := muxsession.ReceiveOwnedDatagram(s.ctx, s.conn)
		if err != nil {
			s.cancel()
			return
		}
		if len(data) < tunnelv1.PeerDeliveryHeaderBytes || len(data) > tunnelv1.MaxWholeRelayBytes {
			record.Release()
			continue
		}
		d, err := tunnelv1.ParsePeerDeliveryHeader(data[:tunnelv1.PeerDeliveryHeaderBytes])
		if err != nil {
			record.Release()
			continue
		}
		s.inputMu.Lock()
		p := s.peers[d.Pair]
		if p == nil || p.binding.Delivery != d {
			s.inputMu.Unlock()
			record.Release()
			continue
		}
		var revision carrierRevision
		if p.destination != nil {
			revision = p.destination.Generation()
		}
		_, frame, err := p.receiveAuth.Open(data)
		packet, valid := p.binding.packet(frame, 1-p.binding.Role)
		depth := 0
		if err == nil && valid && p.binding.admit(packet) && p.replay.acceptPacket(packet, carrierRevision{}) {
			select {
			case p.in <- incomingDatagram{revision: revision, envelope: DatagramEnvelope{source: p, wire: data, record: record}}:
				p.binding.ObservePacket.packet(RelayUDP, Received, packet)
				record = nil
				depth = len(p.in)
			default:
				p.binding.ObservePacket.packet(RelayUDP, ReceiveDropped, packet)
				s.mu.Lock()
				p.drops++
				s.drops++
				s.mu.Unlock()
			}
		}
		s.inputMu.Unlock()
		record.Release()
		// give the pair a turn on a burst, never wait for its consumer.
		yieldPacketBurst(depth, packetQueue)
	}
}

func (s *SharedDatagrams) writeLoop() {
	batch, _ := s.conn.(muxsession.DatagramBatchSender)
	var frames [muxsession.DatagramBurst]*deliveryDatagram
	var packets [muxsession.DatagramBurst][]byte
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		}
		for {
			s.mu.Lock()
			if prev := s.sending; prev != nil {
				s.sending = nil
				if prev.drained != nil && len(prev.out) == 0 {
					close(prev.drained)
					prev.drained = nil
				}
			}
			if s.ctx.Err() != nil {
				s.mu.Unlock()
				return
			}
			var p *sharedPeer
			for range len(s.order) {
				candidate := s.order[s.next]
				s.next = (s.next + 1) % len(s.order)
				if len(candidate.out) != 0 {
					p = candidate
					break
				}
			}
			if p == nil {
				s.mu.Unlock()
				break
			}
			// a busy peer never takes a sibling's turn. batch only a ready
			// prefix from the sole runnable peer, without waiting for more.
			count := 1
			if batch != nil && s.queued == len(p.out) {
				count = min(len(p.out), len(frames))
			}
			copy(frames[:count], p.out)
			for i := range count {
				p.pacer.dequeueLocked(len(p.out) - i - 1)
			}
			n := copy(p.out, p.out[count:])
			clear(p.out[n:])
			p.out = p.out[:n]
			s.queued -= count
			s.sending = p
			p.submitting.Add(1)
			s.mu.Unlock()
			s.submit(p, frames[:count], packets[:count], batch)
			clear(frames[:count])
		}
	}
}

func (s *SharedDatagrams) submit(p *sharedPeer, frames []*deliveryDatagram, packets [][]byte, batch muxsession.DatagramBatchSender) {
	defer p.submitting.Done()
	// authority may expire while queued. never wait on a role lock
	// while holding the scheduler lock, or submit an expired suffix.
	ready := 0
	for _, frame := range frames {
		if !frame.current(p) {
			frame.observe(p, SendDropped)
			deliveryDatagrams.Put(frame)
			continue
		}
		frames[ready], packets[ready] = frame, frame.data[:frame.n:frame.n]
		ready++
	}
	var err error
	sent := 0
	if ready != 0 && batch != nil {
		sent, err = batch.SendDatagrams(p.ctx, packets[:ready])
		if err == nil && sent != ready {
			err = io.ErrShortWrite
		}
	} else if ready != 0 {
		if err = s.conn.SendDatagram(p.ctx, packets[0]); err == nil {
			sent = 1
		}
	}
	for i, frame := range frames[:ready] {
		if i < sent {
			frame.observe(p, Submitted)
		} else {
			frame.observe(p, SendDropped)
		}
		deliveryDatagrams.Put(frame)
	}
	clear(packets[:ready])
	if sent < len(frames) && p.ctx.Err() == nil {
		s.mu.Lock()
		p.drops += uint64(len(frames) - sent)
		s.drops += uint64(len(frames) - sent)
		s.mu.Unlock()
	}
	if err == nil || err == muxsession.ErrDatagramCongestion {
		return
	}
	if _, tooLarge := err.(*quic.DatagramTooLargeError); tooLarge {
		p.tooLarge.Add(1)
		return
	}
	// the writer owns the physical result even when the registration was
	// removed during submission. a sibling can still use the shared socket.
	retired := p.ctx.Err() != nil
	// a send waiting for the writer can instead return the outer session's
	// terminal cause without entering the socket. keep independent failures.
	terminated := s.outer != nil && muxsession.SessionCloseCauseOnly(s.outer, err)
	if !terminated && !muxsession.NormalSessionCloseOnly(err) && !(retired && failure.Only(err, context.Cause(p.ctx))) {
		p.writeErr = err
		if s.writeErr == nil {
			s.writeErr = err
		}
	}
	if !retired {
		s.cancel()
	}
}

func (d *deliveryDatagram) current(p *sharedPeer) bool {
	if p.binding.AdmitPacket != nil {
		frame := d.data[tunnelv1.PeerDeliveryHeaderBytes : d.n-tunnelv1.PeerDeliveryTagBytes]
		packet, ok := p.binding.packet(frame, p.binding.Role)
		if !ok || !p.binding.admit(packet) {
			return false
		}
	}
	return d.until.IsZero() || time.Now().Before(d.until)
}

// QueueStats includes both ingress and egress drops; queued counts egress only.
func (s *SharedDatagrams) QueueStats() (queued, peak int, drops uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queued, s.peak, s.drops
}

func (s *SharedDatagrams) Close() error {
	s.once.Do(func() { s.cancel(); s.wait.Wait() })
	return s.writeErr
}

// SharedDatagramCarrier owns only this pair's registration, not the connection.
type SharedDatagramCarrier struct {
	owner      *SharedDatagrams
	peer       *sharedPeer
	once       sync.Once
	closeOwner func() error
}

func (c *SharedDatagramCarrier) Drops() uint64 {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	return c.peer.drops
}

// during idle shutdown the last inner QUIC packet must reach the socket,
// not just the registration queue. wait only on this registration, bounded
// by the original drain deadline. retirement joins any entered submission.
func (c *SharedDatagramCarrier) flush(ctx context.Context) error {
	s, p := c.owner, c.peer
	s.mu.Lock()
	if p.ctx.Err() != nil {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if len(p.out) == 0 && s.sending != p {
		s.mu.Unlock()
		return nil
	}
	if p.drained == nil {
		p.drained = make(chan struct{})
	}
	drained := p.drained
	s.mu.Unlock()
	select {
	case <-drained:
		if p.ctx.Err() != nil {
			return net.ErrClosed
		}
		return nil
	case <-p.done:
		return net.ErrClosed
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (c *SharedDatagramCarrier) Send(ctx context.Context, frame []byte) error {
	return c.sendBefore(ctx, frame, time.Time{}, nil)
}

// only admission runs here. the shared writer owns any wait on the socket.
func (c *SharedDatagramCarrier) sendBefore(ctx context.Context, frame []byte, until time.Time, retired context.Context) error {
	return c.enqueue(ctx, frame, DatagramEnvelope{}, until, retired, retired != nil && !c.peer.binding.forwarding)
}

// SendBefore is used by the relay's dedicated forwarding worker. only a
// full destination can hold up this worker, never the shared reader.
func (c *SharedDatagramCarrier) SendBefore(ctx context.Context, frame []byte, envelope DatagramEnvelope, until time.Time, retired context.Context) error {
	return c.enqueue(ctx, frame, envelope, until, retired, false)
}

// the endpoint has already entered this revision. publish its ready prefix
// together, without waiting for more data or granting extra scheduler turns.
func (c *SharedDatagramCarrier) sendPackets(ctx context.Context, frames []queuedFrame, until time.Time, retired context.Context) (int, error) {
	if len(frames) == 1 {
		if err := c.sendBefore(ctx, frames[0].data, until, retired); err != nil {
			return 0, err
		}
		return 1, nil
	}
	var burst [directBurst]*deliveryDatagram
	n := 0
	var failure error
	for _, frame := range frames {
		buf, err := c.prepare(frame.data, DatagramEnvelope{}, until)
		if err == ErrFrameDropped {
			continue
		}
		if err != nil {
			failure = err
			break
		}
		burst[n] = buf
		n++
	}
	sent, err := c.publish(ctx, burst[:n], until, retired, true)
	if failure != nil {
		return sent, failure
	}
	return sent, err
}

func (c *SharedDatagramCarrier) enqueue(ctx context.Context, frame []byte, envelope DatagramEnvelope, until time.Time, retired context.Context, endpoint bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	buf, err := c.prepare(frame, envelope, until)
	if err != nil {
		return err
	}
	_, err = c.publish(ctx, []*deliveryDatagram{buf}, until, retired, endpoint)
	return err
}

func (c *SharedDatagramCarrier) prepare(frame []byte, envelope DatagramEnvelope, until time.Time) (*deliveryDatagram, error) {
	packet, valid := c.peer.binding.packet(frame, c.peer.binding.Role)
	if !valid {
		return nil, tunnelv1.ErrPeerPacket
	}
	if !c.peer.binding.admit(packet) {
		return nil, ErrFrameDropped
	}
	buf := deliveryDatagrams.Get().(*deliveryDatagram)
	// the destination still checks its own authority, revision and deadline
	// and seals a fresh AES-GCM record with its own key and packet number.
	// a changed key or binding always needs a new delivery MAC.
	if envelope.matches(c.peer.binding, frame) {
		buf.n, buf.kind, buf.until = copy(buf.data[:], envelope.wire), packet.Kind, until
		return buf, nil
	}
	b, err := c.peer.auth.SealTo(buf.data[:], c.peer.binding.Delivery, frame)
	if err != nil {
		deliveryDatagrams.Put(buf)
		return nil, err
	}
	buf.n, buf.kind, buf.until = len(b), packet.Kind, until
	return buf, nil
}

func (c *SharedDatagramCarrier) publish(ctx context.Context, frames []*deliveryDatagram, until time.Time, retired context.Context, endpoint bool) (int, error) {
	s := c.owner
	s.mu.Lock()
	var err error
	switch {
	case s.ctx.Err() != nil || s.peers[c.peer.binding.Delivery.Pair] != c.peer || retired != nil && retired.Err() != nil:
		err = net.ErrClosed
	case ctx.Err() != nil:
		err = ctx.Err()
	case !until.IsZero() && !time.Now().Before(until):
		err = context.DeadlineExceeded
	}
	if err != nil {
		s.mu.Unlock()
		for _, buf := range frames {
			deliveryDatagrams.Put(buf)
		}
		return 0, err
	}
	depth := len(c.peer.out)
	n := min(len(frames), sharedQueuePerPeer-depth, sharedGlobalQueue-s.queued)
	for i, buf := range frames {
		buf.observe(c.peer, Attempted)
		if i >= n {
			buf.observe(c.peer, SendDropped)
			deliveryDatagrams.Put(buf)
		}
	}
	if dropped := len(frames) - n; dropped != 0 {
		c.peer.drops += uint64(dropped)
		s.drops += uint64(dropped)
		err = ErrFrameDropped
	}
	c.peer.out = append(c.peer.out, frames[:n]...)
	depth += n
	var pace *packetPacer
	// pace endpoints after one burst. a relay worker can keep pulling until
	// its destination is full. leave the next burst in the source's bounded
	// queue until this registration gets a turn. neither shared loop waits.
	if n > 0 && !until.IsZero() && (depth == sharedQueuePerPeer || endpoint && depth >= sharedQueuePerPeer/2) {
		pace = c.peer.pacer.startLocked()
	}
	wake := s.queued == 0 && n != 0
	s.queued += n
	s.peak = max(s.peak, s.queued)
	s.mu.Unlock()
	if wake {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	if pace != nil {
		pace.wait(&s.mu, ctx.Done(), c.peer.done, min(time.Millisecond, time.Until(until)))
	} else if endpoint && depth == sharedQueuePerPeer/2 || depth == sharedQueuePerPeer {
		runtime.Gosched()
	}
	return n, err
}

func (c *SharedDatagramCarrier) Receive(ctx context.Context) ([]byte, error) {
	b, err := c.receive(ctx)
	return b.data, err
}

func (c *SharedDatagramCarrier) ReceiveOwned(ctx context.Context) ([]byte, DatagramEnvelope, error) {
	b, err := c.receive(ctx)
	return b.data, b.envelope, err
}

func (c *SharedDatagramCarrier) receiveForward(ctx context.Context) (queuedFrame, error) {
	return c.receive(ctx)
}

func (c *SharedDatagramCarrier) receive(ctx context.Context) (queuedFrame, error) {
	select {
	case <-ctx.Done():
		return queuedFrame{}, ctx.Err()
	case <-c.peer.done:
		return queuedFrame{}, net.ErrClosed
	case b := <-c.peer.in:
		// if close won the race, a buffered frame must not escape.
		select {
		case <-c.peer.done:
			b.envelope.Release()
			return queuedFrame{}, net.ErrClosed
		default:
		}
		wire := b.envelope.wire
		end := len(wire) - tunnelv1.PeerDeliveryTagBytes
		return queuedFrame{revision: b.revision, envelope: b.envelope, data: wire[tunnelv1.PeerDeliveryHeaderBytes:end:end]}, nil
	}
}

func (c *SharedDatagramCarrier) Close() error {
	if c.closeOwner != nil {
		return c.closeOwner()
	}
	c.once.Do(func() {
		c.owner.inputMu.Lock()
		c.owner.mu.Lock()
		c.owner.removeLocked(c.peer)
		c.owner.mu.Unlock()
		c.owner.inputMu.Unlock()
		c.peer.submitting.Wait()
	})
	return c.peer.writeErr
}
