package peer

import (
	"bytes"
	"context"
	"crypto/subtle"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

const (
	sharedMaxPeers     = 64
	sharedQueuePerPeer = 2 * muxsession.DatagramBurst
	sharedGlobalQueue  = 256
)

// PairBinding is supplied by the role owner after authenticating an exact pair,
// delivery generation, direction, and path. the identifier alone is never a service grant.
type PairBinding struct {
	Delivery tunnelv1.PeerDelivery
	Key      [32]byte
	Role     uint8
	Path     uint8
	service  bool
	grant    *servicePacketGrant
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

func (b *PairBinding) admit(p tunnelv1.PeerPacket) bool {
	return b.admitExcept(p, nil)
}

func (b *PairBinding) admitExcept(p tunnelv1.PeerPacket, shared *servicePacketGrant) bool {
	// admission needs only the authenticated header. a callback must not
	// change bytes that another owner has already signed or verified.
	p.Payload = nil
	return (b.AdmitPacket == nil || b.AdmitPacket(p)) && (b.grant == nil || b.grant == shared || b.grant.admit(p))
}

// check both installations before each physical submission. when the
// relay installed one grant on both legs, check it once for this packet.
// independent registration checks still apply on both sides.
func (b *PairBinding) admitsFrom(p tunnelv1.PeerPacket, udp *sharedPeer, stream *SharedStreamCarrier) bool {
	var src *PairBinding
	switch {
	case udp != nil:
		if udp.ctx.Err() != nil {
			return false
		}
		src = &udp.binding
	case stream != nil:
		if !stream.current() {
			return false
		}
		src = &stream.pair.binding
	default:
		return b.admit(p)
	}
	return src.admitExcept(p, b.grant) && b.admit(p)
}

func (b PairBinding) packet(frame []byte, sender uint8) (tunnelv1.PeerPacket, bool) {
	p, err := tunnelv1.ParseRelayPeerPacket(frame)
	return p, err == nil && b.matches(p, sender)
}

func (b PairBinding) matches(p tunnelv1.PeerPacket, sender uint8) bool {
	// only endpoints possess the session key. relays check the authenticated
	// envelope, shape, direction, revision, and replay, never the inner MAC.
	generation := b.Delivery.Generation
	if b.service {
		// repairs advance the outer revision, not the established inner peer.
		generation = 1
	}
	return p.Sender == sender && p.Path == b.Path && p.BindingGeneration == generation
}

type sharedPeer struct {
	binding     PairBinding
	auth        tunnelv1.PeerDeliveryAuth
	receiveAuth tunnelv1.PeerDeliveryAuth
	ctx         context.Context
	cancel      context.CancelFunc
	in          *muxsession.DatagramQueue[ForwardDatagram]
	destination *CarrierSlot
	out         []*deliveryDatagram
	done        chan struct{}
	drops       uint64
	tooLarge    atomic.Uint64
	pacer       *packetPacer
	replay      replayWindow
	submitting  sync.WaitGroup
	sending     bool // a member of the current physical turn, protected by owner.mu
	drained     chan struct{}
	writeErr    error // read after submitting.Wait
}

// ForwardDatagram moves one packet from the reader through admission to
// the endpoint or forwarding writer. Data is immutable until Release.
// only a shared reader can supply a verified delivery envelope. only a
// nominated reader can supply an endpoint-authenticated direct packet.
type ForwardDatagram struct {
	Data      []byte
	source    *sharedPeer
	wire      []byte
	record    *muxsession.DatagramBuffer
	stream    *streamRecord
	packet    tunnelv1.PeerPacket
	nominated packetStorage
	revision  carrierRevision
}

func (f *ForwardDatagram) Release() {
	if f.stream != nil {
		f.stream.Release()
	}
	if f.nominated != nil {
		f.nominated.Release()
	}
	f.record.Release()
	*f = ForwardDatagram{}
}

func releaseDatagrams(frames []ForwardDatagram) {
	for i := range frames {
		frames[i].Release()
	}
}

func (e *ForwardDatagram) owns(frame []byte) bool {
	if e == nil || len(frame) == 0 {
		return false
	}
	start := tunnelv1.PeerDeliveryHeaderBytes
	if e.stream != nil {
		// stream records include the length prefix in their immutable bytes.
		if e.source != nil || e.stream.source == nil || len(e.wire) == 0 || &e.wire[0] != &e.stream.bytes[0] {
			return false
		}
		start += 2
	} else if e.source == nil {
		return false
	}
	return len(frame)+start+tunnelv1.PeerDeliveryTagBytes == len(e.wire) && &frame[0] == &e.wire[start]
}

// Header never exposes the payload to role admission. a standalone frame
// has no delivery proof and needs its own parse.
func (f *ForwardDatagram) Header() (tunnelv1.PeerPacket, bool) {
	p, ok := f.parse(f.Data)
	p.Payload = nil
	return p, ok
}

func (e *ForwardDatagram) parse(frame []byte) (tunnelv1.PeerPacket, bool) {
	if e.owns(frame) {
		return e.packet, true
	}
	p, err := tunnelv1.ParseRelayPeerPacket(frame)
	return p, err == nil
}

func (e *ForwardDatagram) matches(dst PairBinding, frame []byte) bool {
	return e != nil && e.source != nil && e.owns(frame) && e.source.binding.opposite(dst)
}

func (e *ForwardDatagram) matchesStream(dst PairBinding, frame []byte) bool {
	return e != nil && e.stream != nil && e.owns(frame) && e.stream.source.pair.binding.opposite(dst)
}

func (src *PairBinding) opposite(dst PairBinding) bool {
	return src.Delivery == dst.Delivery && src.service == dst.service && src.Role != dst.Role &&
		src.Path == dst.Path && subtle.ConstantTimeCompare(src.Key[:], dst.Key[:]) == 1
}

// each accepted envelope belongs to its queue until the writer takes it.
// retirement can release queued entries, never the writer's in-flight entry.
type deliveryDatagram struct {
	submission frameSubmission
	data       [tunnelv1.MaxWholeRelayBytes]byte
	// a relay can move a verified input record straight to its output
	// scheduler. it still writes a fresh protected record on the other leg.
	forwarded muxsession.OwnedDatagram
	stream    *SharedStreamCarrier
	source    *sharedPeer
	peer      *sharedPeer
	n         int
	header    tunnelv1.PeerPacket
	fence     deliveryFence
	retired   context.Context
	until     time.Time
}

// the physical writer can outlive the endpoint sender's turn. keep the
// original binding, including across a suspension without a slot change.
type deliveryFence struct {
	endpoint *Endpoint
	epoch    uint64
	revision carrierRevision
}

func (d *deliveryDatagram) wire() []byte {
	if d.forwarded.Buffer != nil {
		return d.forwarded.Data
	}
	return d.data[:d.n:d.n]
}

func (d *deliveryDatagram) observe(p *sharedPeer, stage PacketStage) {
	if observe := p.binding.ObservePacket; observe != nil {
		observe(PacketEvent{RelayUDP, p.binding.Path, stage, d.header.Kind, d.n - tunnelv1.PeerDeliveryHeaderBytes - tunnelv1.PeerDeliveryTagBytes - tunnelv1.PeerPacketOverhead})
	}
}

var deliveryDatagrams = sync.Pool{New: func() any { return new(deliveryDatagram) }}

func (d *deliveryDatagram) release() {
	if d != nil {
		d.submission.discarded()
		if d.forwarded.Buffer != nil {
			d.forwarded.Buffer.Release()
			d.forwarded = muxsession.OwnedDatagram{}
		}
		d.fence = deliveryFence{}
		d.retired = nil
		d.peer = nil
		d.stream = nil
		d.source = nil
		deliveryDatagrams.Put(d)
	}
}

func (p *sharedPeer) discardQueues() {
	for _, frame := range p.out {
		frame.observe(p, SendDropped)
		frame.release()
	}
	p.out = nil
	// the session lock excludes new admissions. an entered receiver may
	// already own one record, which stays live until that reader finishes.
	p.in.Discard(func(d ForwardDatagram) { d.Release() })
}

// replayWindow accepts two fragments of one sequence once, in any order,
// while bounding out-of-order delivery independently for each registration.
type replayWindow struct {
	highest   uint64
	sequence  [64]uint64
	fragments [64]uint8
	revision  [64]carrierRevision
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
	sending        bool
	mixed          context.Context
	interrupt      context.CancelFunc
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
	// the shared reader never waits for an endpoint or forwarding worker.
	p := &sharedPeer{binding: b, ctx: ctx, cancel: cancel, in: muxsession.NewDatagramQueue[ForwardDatagram](packetInput), done: make(chan struct{}), destination: destination}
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
	if p.sending && s.interrupt != nil {
		s.interrupt()
		s.mixed, s.interrupt = nil, nil
	}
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
	var records [muxsession.DatagramBurst]muxsession.OwnedDatagram
	for {
		n, err := s.conn.ReceiveDatagrams(s.ctx, records[:])
		if err != nil {
			s.cancel()
			return
		}
		s.inputMu.Lock()
		depth := s.admitRecords(records[:n])
		s.inputMu.Unlock()
		clear(records[:n])
		yieldPacketBurst(depth, packetInput)
	}
}

// one reader owns registration lookup, envelope verification and replay.
// publish consecutive records for the same destination together, with the
// exact destination revision seen before each record's admission.
func (s *SharedDatagrams) admitRecords(records []muxsession.OwnedDatagram) int {
	var frames [muxsession.DatagramBurst]ForwardDatagram
	var events [muxsession.DatagramBurst]PacketEvent
	var owner *sharedPeer
	count, depth := 0, 0
	publish := func() {
		if count == 0 {
			return
		}
		n, queued := owner.in.Push(frames[:count])
		depth = max(depth, queued)
		for i, event := range events[:count] {
			if i >= n {
				event.Stage = ReceiveDropped
				frames[i].Release()
			}
			if observe := owner.binding.ObservePacket; observe != nil {
				observe(event)
			}
		}
		if n < count {
			s.mu.Lock()
			owner.drops += uint64(count - n)
			s.drops += uint64(count - n)
			s.mu.Unlock()
		}
		count = 0
	}
	for _, item := range records {
		data, record := item.Data, item.Buffer
		if len(data) < tunnelv1.PeerDeliveryHeaderBytes || len(data) > tunnelv1.MaxWholeRelayBytes {
			record.Release()
			continue
		}
		d, err := tunnelv1.ParsePeerDeliveryHeader(data[:tunnelv1.PeerDeliveryHeaderBytes])
		if err != nil {
			record.Release()
			continue
		}
		p := s.peers[d.Pair]
		if p == nil || p.binding.Delivery != d {
			record.Release()
			continue
		}
		if p != owner {
			publish()
			owner = p
		}
		var revision carrierRevision
		if p.destination != nil {
			revision = p.destination.Generation()
		}
		_, frame, packet, err := p.receiveAuth.OpenPacket(data)
		if err == nil && p.binding.matches(packet, 1-p.binding.Role) && p.binding.admit(packet) && p.replay.acceptPacket(packet, revision) {
			frames[count] = ForwardDatagram{Data: frame, revision: revision,
				source: p, wire: data, record: record, packet: packet}
			events[count] = PacketEvent{RelayUDP, packet.Path, Received, packet.Kind, len(packet.Payload)}
			count++
		} else {
			record.Release()
		}
	}
	publish()
	return depth
}

func (e *Endpoint) relayWriteCurrent(fence deliveryFence, frames []*deliveryDatagram) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctx.Err() != nil || e.bindingEpoch != fence.epoch || !fence.revision.available() {
		return false
	}
	now := time.Now()
	for _, frame := range frames {
		if !frame.until.IsZero() && !now.Before(frame.until) {
			return false
		}
		if frame.header.Kind == tunnelv1.PeerData {
			p := e.paths[frame.header.Path]
			if !e.bindingActive || p.revision != fence.revision || p.failed || frame.n > tunnelv1.MaxPeerDeliveryBytes && !p.size.proved(now) {
				return false
			}
		}
	}
	return true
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
	if len(p.out) == 0 && !p.sending {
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
	return c.SendPacketsBefore(ctx, []ForwardDatagram{{Data: frame}}, time.Time{}, nil)
}

// SendPacketsBefore moves eligible owned records to the destination
// scheduler. the caller releases the remaining envelopes, even on error.
func (c *SharedDatagramCarrier) SendPacketsBefore(ctx context.Context, packets []ForwardDatagram, until time.Time, retired context.Context) error {
	if len(packets) > muxsession.DatagramBurst {
		return ErrConfiguration
	}
	var frames [muxsession.DatagramBurst]queuedFrame
	for i := range packets {
		frames[i] = queuedFrame{data: packets[i].Data, envelope: &packets[i]}
	}
	_, err := c.submitFrames(ctx, frames[:len(packets)], until, retired, false)
	return err
}

// the endpoint has already entered this revision. publish its ready prefix
// together, without waiting for more data or granting extra scheduler turns.
func (c *SharedDatagramCarrier) sendPackets(ctx context.Context, frames []queuedFrame, until time.Time, retired context.Context) (int, error) {
	return c.submitFrames(ctx, frames, until, retired, true)
}

func (c *SharedDatagramCarrier) submitFrames(ctx context.Context, frames []queuedFrame, until time.Time, retired context.Context, endpoint bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var burst [muxsession.DatagramBurst]*deliveryDatagram
	n := 0
	var failure error
	for i, frame := range frames {
		buf := frame.buffer
		if buf == nil {
			buf = deliveryDatagrams.Get().(*deliveryDatagram)
		}
		err := c.prepare(buf, frame.data, frame.envelope, until)
		if err != nil {
			if frame.buffer == nil {
				buf.release()
			}
			if err == ErrFrameDropped {
				continue
			}
			failure = err
			break
		}
		burst[n] = buf
		frames[i].buffer = nil // publish owns this buffer even on rejection
		n++
	}
	if n == 0 && failure == nil {
		return 0, ErrFrameDropped
	}
	sent, err := c.publish(ctx, burst[:n], until, retired, endpoint)
	if failure != nil {
		return sent, failure
	}
	return sent, err
}

func (c *SharedDatagramCarrier) prepare(buf *deliveryDatagram, frame []byte, envelope *ForwardDatagram, until time.Time) error {
	packet, valid := envelope.parse(frame)
	if !valid || !c.peer.binding.matches(packet, c.peer.binding.Role) {
		return tunnelv1.ErrPeerPacket
	}
	if !c.peer.binding.admit(packet) {
		return ErrFrameDropped
	}
	// only the scheduler owns these sealed bytes. retain their validated
	// header for fresh role checks without reparsing or lending the payload.
	packet.Payload = nil
	buf.header, buf.until, buf.peer = packet, until, c.peer
	if envelope != nil {
		buf.source = envelope.source
	}
	if envelope != nil && envelope.stream != nil {
		// the mixed path needs a datagram proof, but keeps its stream
		// installation through the last physical submission check.
		buf.stream = envelope.stream.source
	}
	// the destination still checks its own authority, revision and deadline
	// and seals a fresh AES-GCM record with its own key and packet number.
	// a changed key or binding always needs a new delivery MAC.
	if envelope.matches(c.peer.binding, frame) {
		if envelope.record != nil {
			buf.forwarded = muxsession.OwnedDatagram{Data: envelope.wire, Buffer: envelope.record}
			*envelope = ForwardDatagram{}
			buf.n = len(buf.forwarded.Data)
		} else {
			buf.n = copy(buf.data[:], envelope.wire)
		}
		return nil
	}
	b, err := c.peer.auth.SealTo(buf.data[:], c.peer.binding.Delivery, frame)
	if err != nil {
		return err
	}
	buf.n = len(b)
	return nil
}

func (c *SharedDatagramCarrier) publish(ctx context.Context, frames []*deliveryDatagram, until time.Time, retired context.Context, endpoint bool) (int, error) {
	s := c.owner
	s.mu.Lock()
	var err error
	switch {
	case s.ctx.Err() != nil || s.peers[c.peer.binding.Delivery.Pair] != c.peer:
		err = net.ErrClosed
	case ctx.Err() != nil:
		err = ctx.Err()
	case retired != nil && retired.Err() != nil:
		err = ErrFrameDropped
	case !until.IsZero() && !time.Now().Before(until):
		err = context.DeadlineExceeded
	}
	if err != nil {
		s.mu.Unlock()
		for _, buf := range frames {
			buf.release()
		}
		return 0, err
	}
	depth := len(c.peer.out)
	n := min(len(frames), sharedQueuePerPeer-depth, sharedGlobalQueue-s.queued)
	for i, buf := range frames {
		buf.observe(c.peer, Attempted)
		if i >= n {
			buf.observe(c.peer, SendDropped)
			buf.release()
		} else {
			// a forwarder can lose its source or destination while the
			// socket owns a partial batch.
			buf.retired = retired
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
	// pace endpoints after one physical burst. a relay worker can pull until
	// its destination is full. leave the next burst in the source's bounded
	// queue until this registration gets a turn. neither shared loop waits.
	if n > 0 && !until.IsZero() && (depth == sharedQueuePerPeer || (endpoint || n > 1) && depth >= sharedQueuePerPeer/2) {
		pace = c.peer.pacer.startLocked()
	}
	// an active writer checks the queue again before it parks.
	wake := !s.sending && s.queued == 0 && n != 0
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
	var one [1]ForwardDatagram
	_, err := c.ReceivePackets(ctx, one[:])
	if err != nil {
		return nil, err
	}
	return one[0].detach(), nil
}

// Carrier.Receive transfers a standalone slice; it has no release callback.
func (e *ForwardDatagram) detach() []byte {
	if e.record == nil && e.nominated == nil && e.stream == nil {
		return e.Data
	}
	data := bytes.Clone(e.Data)
	e.Release()
	return data
}

func (c *SharedDatagramCarrier) ReceivePackets(ctx context.Context, dst []ForwardDatagram) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.peer.done:
		return 0, net.ErrClosed
	case <-c.peer.in.Ready():
		n := c.peer.in.Take(dst)
		// if close won the race, a buffered frame must not escape.
		if n == 0 || c.peer.ctx.Err() != nil {
			releaseDatagrams(dst[:n])
			return 0, net.ErrClosed
		}
		return n, nil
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
