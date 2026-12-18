package peer

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

const (
	RelayA = iota
	RelayB
	Direct

	relayPathCount    = 2
	pathCount         = relayPathCount
	deliveryPathCount = 3
	packetQueue       = 64
	// match one inner QUIC receive queue. an authenticated burst can arrive
	// while the reader is running the previous turn. drop overflow locally.
	packetInput = 256
	directBurst = 8
	directTurn  = 3 * directBurst
	// a fixed ring bounds incomplete fragments independently of sender input.
	reassemblySlots = 64
)

var ErrConfiguration = errors.New("peer packet configuration is invalid")

type Config struct {
	// Key is the stable endpoint-only session key, never a relay envelope key.
	Key   [32]byte
	Role  uint8
	Paths [pathCount]Carrier
	// direct is optional delivery, never evidence of relay authorization.
	Direct *CarrierSlot
	// Binding is the initial active revision. zero defaults to revision one for
	// fixed-carrier users; rebind-capable owners supply the control revision.
	Binding       BindingRevision
	PathSelection pathselection.Mode
	ObservePacket PacketObserver
	// intervals are configurable for network-fault qualification.
	ProbeInterval time.Duration
	PathTimeout   time.Duration
}

type fragment struct {
	sequence uint64
	revision carrierRevision
	total    uint16
	mask     uint8
	data     *packetBuffer
}

func (f *fragment) release() {
	if f.data != nil {
		f.data.Release()
		*f = fragment{}
	}
}

type path struct {
	carrier    Carrier
	queue      frameQueue
	failedDone chan struct{}
	revision   carrierRevision
	closeOnce  sync.Once
	closeErr   error
	// health, measurements, and counters are protected by Endpoint.mu.
	alive, failed bool
	ack           time.Time
	quality       pathQuality
	proof         BindingPathProof
	size          *packetSize
	pacer         *packetPacer
	stats         PathStats
	// relay reassembly, replay and data counters use relayInput,
	// independently of send and probe updates.
	relayReceived, relayDropped uint64
	fragments                   [reassemblySlots]fragment
	highest                     uint64
	complete                    [reassemblySlots]uint64
}

type queuedFrame struct {
	envelope *ForwardDatagram
	revision carrierRevision
	data     []byte
	buffer   *deliveryDatagram
	epoch    uint64
	kind     tunnelv1.PeerPacketKind
	probe    uint64
	flushed  chan struct{}
}

type queuedPacket struct {
	data     []byte
	buffer   packetStorage
	revision carrierRevision
	epoch    uint64
	direct   bool
}

type packetStorage interface{ Release() }

func (p queuedPacket) release() {
	if p.buffer != nil {
		p.buffer.Release()
	}
}

// the input queue owns a complete inner packet until the caller-buffer copy.
type packetBuffer [tunnelv1.MaxPeerPacketBytes]byte

var packetBuffers = sync.Pool{New: func() any { return new(packetBuffer) }}

func (b *packetBuffer) Release() { packetBuffers.Put(b) }

func (p *path) refreshRevisionLocked() {
	if slot, ok := p.carrier.(*CarrierSlot); ok {
		if next := slot.Generation(); next != p.revision {
			p.revision = next
			p.resetHealthLocked()
		}
	}
}

func (p *path) resetHealthLocked() {
	p.pacer.resumeLocked()
	p.pacer = nil
	p.alive = false
	p.ack = time.Time{}
	p.quality = pathQuality{}
	p.proof = BindingPathProof{}
	p.size = nil
	p.stats.RTT = 0
}

func (p *path) close() error {
	p.closeOnce.Do(func() { p.closeErr = p.carrier.Close() })
	return p.closeErr
}

type PathStats struct {
	// sent frames count accepted carrier calls, not remote delivery.
	SentFrames, ReceivedFrames, DroppedFrames  uint64
	PeakQueuedFrames                           int
	RTT                                        time.Duration
	ProbeReplies, UnansweredProbes, QueueDrops uint64
}

// Endpoint implements net.PacketConn with stable logical addresses. path changes
// only change encrypted packet delivery; QUIC retains every application stream.
// key-bound round trips validate delivery, not target access.
type Endpoint struct {
	config    Config
	sizing    packetSizing
	signer    *tunnelv1.PeerPacketAuth
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	bindingMu sync.Mutex
	// relay input never waits for path selection or signing. binding changes
	// take mu then relayInput; either protects a read of the binding state.
	relayInput      sync.Mutex
	binding         BindingRevision
	bindingEpoch    uint64
	bindingActive   bool
	bindingPending  bool
	paths           [deliveryPathCount]*path
	active          int
	drainUntil      time.Time
	selectedAt      time.Time
	challenger      int
	challengerSince time.Time
	seq             atomic.Uint64
	input           *muxsession.DatagramQueue[queuedPacket]
	read            deadline
	write           deadline
	wait            sync.WaitGroup
	once            sync.Once
	err             error
}

type logicalAddr struct {
	role uint8
}

// carrier repair follows the endpoint's actual probe and failure intervals.
func (e *Endpoint) ProbeInterval() time.Duration { return e.config.ProbeInterval }
func (e *Endpoint) PathTimeout() time.Duration   { return e.config.PathTimeout }

// DeliveryDrainTimeout leaves one path-failure interval for detection and another
// for QUIC retransmission, plus one probe period for recovered-path evidence.
// completion still ends earlier when the visitor's authority or owner expires.
func (e *Endpoint) DeliveryDrainTimeout() time.Duration {
	return 2*e.config.PathTimeout + e.config.ProbeInterval
}

func (a logicalAddr) Network() string { return "tnl-peer" }
func (a logicalAddr) String() string {
	if a.role == 0 {
		return "connector"
	}
	return "publisher"
}

func New(parent context.Context, config Config) (*Endpoint, error) {
	if config.Role > 1 || config.Key == [32]byte{} || config.Paths[RelayA] == nil || config.Paths[RelayB] == nil {
		return nil, ErrConfiguration
	}
	if config.PathSelection == "" {
		config.PathSelection = pathselection.Auto
	}
	if !config.PathSelection.Valid() {
		return nil, ErrConfiguration
	}
	if config.ProbeInterval == 0 {
		config.ProbeInterval = time.Second
	}
	if config.PathTimeout == 0 {
		config.PathTimeout = 3 * time.Second
	}
	if config.ProbeInterval < time.Millisecond || config.PathTimeout < 3*config.ProbeInterval {
		return nil, ErrConfiguration
	}
	ctx, cancel := context.WithCancel(parent)
	if config.Binding == (BindingRevision{}) {
		config.Binding.Generation = 1
	} else if config.Binding.Generation < 1 || !(opaqueid.Valid(config.Binding.PairID, "cpp_") || opaqueid.Valid(config.Binding.PairID, tunnelv1.IngressPeerPrefix)) ||
		(config.Binding.OperationID != "" || config.Binding.Challenge != "") && !config.Binding.valid() {
		cancel()
		return nil, ErrConfiguration
	}
	e := &Endpoint{config: config, ctx: ctx, cancel: cancel, active: RelayA, challenger: -1, input: muxsession.NewDatagramQueue[queuedPacket](packetInput), binding: config.Binding, bindingActive: true}
	e.read.changed, e.write.changed = make(chan struct{}), make(chan struct{})
	for index, carrier := range config.Paths {
		if carrier == nil {
			continue
		}
		p := &path{carrier: carrier, queue: newFrameQueue(packetQueue), failedDone: make(chan struct{})}
		e.paths[index] = p
	}
	if config.Direct != nil {
		e.paths[Direct] = &path{carrier: config.Direct, queue: newFrameQueue(packetQueue), failedDone: make(chan struct{})}
	}
	for index, p := range e.paths {
		if p == nil {
			continue
		}
		e.wait.Go(func() { e.sendLoop(index, p) })
		e.wait.Go(func() { e.receiveLoop(index, p) })
	}
	e.wait.Go(e.probeLoop)
	e.wait.Go(func() {
		<-ctx.Done()
		for _, p := range e.paths {
			if p != nil {
				e.err = errors.Join(e.err, p.close())
			}
		}
	})
	return e, nil
}

func (e *Endpoint) LocalAddr() net.Addr { return logicalAddr{role: e.config.Role} }
func (e *Endpoint) RemoteAddr() net.Addr {
	return logicalAddr{role: 1 - e.config.Role}
}

func (e *Endpoint) ActivePath() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.chooseLocked()
	return e.active
}

// LastSelectedPath samples the last selection without running path selection.
// diagnostics must report health separately; the last path can be unavailable.
func (e *Endpoint) LastSelectedPath() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active
}

// DeliveryObservation samples selection and its exact carrier under one lock.
// it is not a per-packet trace. an unavailable or unproven path stays unknown.
type DeliveryObservation struct {
	Path       int
	Binding    BindingRevision
	Carrier    carrierRevision
	ObservedAt time.Time
}

func (e *Endpoint) ObserveDelivery() (DeliveryObservation, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if e.ctx.Err() != nil || !e.bindingActive {
		return DeliveryObservation{}, false
	}
	e.chooseAtLocked(now)
	if !e.healthyLocked(e.active, now) {
		return DeliveryObservation{}, false
	}
	return DeliveryObservation{Path: e.active, Binding: e.binding, Carrier: e.paths[e.active].revision, ObservedAt: now}, true
}

// PathHealthy reports fresh packet-probe evidence, not merely the last selected
// path. when every path is down, ActivePath may still name an unusable carrier.
func (e *Endpoint) PathHealthy(index int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if index < 0 || index >= deliveryPathCount || e.paths[index] == nil || e.ctx.Err() != nil {
		return false
	}
	if index == Direct {
		return e.directHealthyLocked(time.Now())
	}
	p := e.paths[index]
	p.refreshRevisionLocked()
	return p.alive && !p.failed && time.Since(p.ack) <= e.config.PathTimeout
}

func (e *Endpoint) Stats(index int) PathStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	if index < 0 || index >= deliveryPathCount || e.paths[index] == nil {
		return PathStats{}
	}
	p := e.paths[index]
	p.refreshRevisionLocked()
	stats := p.stats
	e.relayInput.Lock()
	stats.ReceivedFrames += p.relayReceived
	stats.DroppedFrames += p.relayDropped
	e.relayInput.Unlock()
	return stats
}

func (e *Endpoint) ReadFrom(b []byte) (int, net.Addr, error) {
	dst := [1]packetDestination{{data: b}}
	if _, err := e.readInto(dst[:]); err != nil {
		return 0, nil, err
	}
	return dst[0].n, e.RemoteAddr(), nil
}

func (e *Endpoint) readReady(dst []queuedPacket) (int, error) {
	for {
		timer, changed := e.read.wait()
		select {
		case <-e.ctx.Done():
			timer.Stop()
			return 0, net.ErrClosed
		case <-changed:
			timer.Stop()
			continue
		case <-timer.C:
			return 0, os.ErrDeadlineExceeded
		case <-e.input.Ready():
			timer.Stop()
			if n := e.input.Take(dst); n != 0 {
				return n, nil
			}
		}
	}
}

func (e *Endpoint) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr != e.RemoteAddr() || len(b) == 0 || len(b) > tunnelv1.MaxPeerPacketBytes {
		return 0, tunnelv1.ErrPeerPacket
	}
	return e.writePackets(b, len(b))
}

// give runnable consumers a turn at half and full capacity, outside all locks.
func yieldPacketBurst(depth, capacity int) {
	if depth == capacity/2 || depth == capacity {
		runtime.Gosched()
	}
}

func (e *Endpoint) enqueueLocked(index int, packet tunnelv1.PeerPacket, revision carrierRevision) bool {
	packet.Sender, packet.Path = e.config.Role, uint8(index)
	if packet.BindingGeneration == 0 {
		packet.BindingGeneration = uint64(e.binding.Generation)
	}
	p := e.paths[index]
	if p == nil || p.failed || packet.BindingGeneration != uint64(e.binding.Generation) ||
		!e.bindingActive && (packet.Kind == tunnelv1.PeerData || packet.Total == tunnelv1.MaxPeerPacketBytes) {
		return false
	}
	p.refreshRevisionLocked()
	if p.revision != revision || index == Direct && (!e.bindingActive || packet.Kind == tunnelv1.PeerData && !e.directHealthyLocked(time.Now())) {
		p.stats.DroppedFrames++
		return false
	}
	frame, err := signFrame(e.signerLocked(), packet, revision, e.bindingEpoch)
	if err != nil {
		return false
	}
	if packet.Kind == tunnelv1.PeerProbe && len(packet.Payload) == 16 {
		frame.probe = packet.Sequence
	}
	return e.publishLocked(index, []queuedFrame{frame}) == 1
}

func (p *path) takeLocked(limit int) []queuedFrame {
	frames := p.queue.take(limit)
	for range frames {
		p.quality.pressure.dequeue()
		p.pacer.dequeueLocked(p.queue.count)
	}
	return frames
}

func (p *path) recordSendLocked(frame queuedFrame, whole bool, count, sent int) {
	p.stats.SentFrames += uint64(sent)
	if sent == count {
		return
	}
	p.stats.DroppedFrames += uint64(count - sent)
	if whole && p.size != nil && frame.revision == p.revision {
		// a reply already in flight predates this local rejection. require
		// a new challenge before trying whole data again.
		p.size.until, p.size.sent = time.Time{}, time.Time{}
	}
	if frame.probe != 0 {
		// a locally declined probe cannot measure network loss.
		for i := range p.quality.probes {
			if p.quality.probes[i].sequence == frame.probe {
				p.quality.probes[i] = pathProbe{}
				break
			}
		}
	}
}

func (e *Endpoint) sendLoop(index int, p *path) {
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-p.queue.ready:
		}
		e.mu.Lock()
		frame := p.queue.frames[p.queue.head]
		if frame.flushed != nil {
			clear(p.takeLocked(1))
			e.mu.Unlock()
			close(frame.flushed)
			continue
		}
		until := time.Now().Add(e.config.PathTimeout)
		var err error
		sent := 0
		p.refreshRevisionLocked()
		whole := len(frame.data) > tunnelv1.MaxPeerFrameBytes
		if frame.epoch != e.bindingEpoch || frame.revision != p.revision ||
			index == Direct && !e.directSendAllowedLocked(p, frame.kind, whole) ||
			index < relayPathCount && whole && frame.kind == tunnelv1.PeerData && !p.size.proved(time.Now()) {
			dropped := p.takeLocked(directTurn)
			p.stats.DroppedFrames += uint64(len(dropped))
			e.mu.Unlock()
			releaseFrames(dropped)
			continue
		}
		if frame.probe != 0 && !p.quality.start(frame.probe, time.Now()) {
			p.stats.DroppedFrames++
			dropped := p.takeLocked(1)
			e.mu.Unlock()
			releaseFrames(dropped)
			continue
		}
		slot, replaceable := p.carrier.(*CarrierSlot)
		var entered *installedCarrier
		if replaceable {
			entered, err = slot.enter(e.ctx, frame.revision)
		}
		var direct directPacketIO
		if index == Direct {
			direct = entered.directFor(e)
		}
		var datagrams *SharedDatagramCarrier
		var stream *registeredStreamCarrier
		if entered != nil && index < relayPathCount {
			datagrams, _ = entered.carrier.(*SharedDatagramCarrier)
			if datagrams == nil && !whole {
				stream = entered.stream()
			}
		}
		limit := 1
		switch {
		case direct != nil && whole:
			limit = directTurn
		case datagrams != nil:
			limit = trainFrames
		case direct != nil || stream != nil:
			limit = directBurst
		}
		frames := p.takeLocked(limit)
		count := len(frames)
		e.mu.Unlock()
		switch {
		case !replaceable:
			ctx, cancel := context.WithDeadline(e.ctx, until)
			err = p.carrier.Send(ctx, frame.data)
			cancel()
			if err == nil {
				sent = 1
			}
		case direct != nil:
			var writeErr error
			sent, writeErr = direct.sendPackets(frames, until)
			slot.finishSend(frame.revision, entered, writeErr)
		case datagrams != nil:
			for _, f := range frames {
				f.buffer.fence = deliveryFence{endpoint: e, epoch: f.epoch, revision: f.revision}
			}
			n, writeErr := datagrams.sendPackets(e.ctx, frames, until, entered.ctx)
			sent = n
			slot.finishSend(frame.revision, entered, writeErr)
		case stream != nil:
			ctx, cancel := context.WithDeadline(e.ctx, until)
			stop := context.AfterFunc(entered.ctx, cancel)
			n, writeErr := stream.sendPackets(ctx, frames, e)
			stop()
			cancel()
			sent = n
			slot.finishSend(frame.revision, entered, writeErr)
		case entered != nil:
			if slot.sendEntered(e.ctx, frame.data, frame.revision, entered, until) {
				sent = 1
			}
		}
		releaseFrames(frames)
		e.mu.Lock()
		p.recordSendLocked(frame, index == Direct && whole, count, sent)
		e.mu.Unlock()
		if err != nil && err != ErrFrameDropped {
			e.fail(index)
			return
		}
	}
}

// flush hands already-queued frames to their carriers before their owner closes
// the packet transport. a shared UDP registration has its own queue to drain.
func (e *Endpoint) flush(ctx context.Context, p *path) error {
	done := make(chan struct{})
	for {
		e.mu.Lock()
		if e.ctx.Err() != nil {
			e.mu.Unlock()
			return net.ErrClosed
		}
		if p.queue.publish([]queuedFrame{{flushed: done}}) != 0 {
			e.mu.Unlock()
			break
		}
		if p.queue.space == nil {
			p.queue.space = make(chan struct{})
		}
		space := p.queue.space
		e.mu.Unlock()
		select {
		case <-space:
		case <-p.failedDone:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-e.ctx.Done():
			return net.ErrClosed
		}
	}
	select {
	case <-done:
	case <-p.failedDone:
		// a failed sender cannot consume its queued flush marker.
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-e.ctx.Done():
		return net.ErrClosed
	}
	return nil
}

func (e *Endpoint) fail(index int) {
	e.mu.Lock()
	p := e.paths[index]
	if !p.failed && p.failedDone != nil {
		close(p.failedDone)
	}
	p.failed, p.alive = true, false
	e.chooseLocked()
	terminal := true
	for _, candidate := range e.paths {
		if candidate != nil && !candidate.failed {
			terminal = false
		}
	}
	e.mu.Unlock()
	// static carriers remain terminal. replaceable slots only fail at shutdown;
	// temporary loss of both slots is bounded by inner QUIC and role authority.
	if terminal {
		e.cancel()
	}
	_ = p.close()
}

func (e *Endpoint) probeLoop() {
	ticker := time.NewTicker(e.config.ProbeInterval)
	defer ticker.Stop()
	for {
		now := time.Now()
		for index, p := range e.paths {
			if p == nil {
				continue
			}
			e.mu.Lock()
			p.refreshRevisionLocked()
			if p.failed || !p.revision.available() || index == Direct && !e.bindingActive {
				e.mu.Unlock()
				continue
			}
			if now.Sub(p.ack) > e.config.PathTimeout {
				p.alive = false
			}
			e.probeLocked(index, now)
			e.probeSizeLocked(index, p, now)
			e.chooseLocked()
			e.mu.Unlock()
		}
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (e *Endpoint) receiveLoop(index int, p *path) {
	verify := tunnelv1.NewPeerPacketAuth(e.config.Key)
	var owner *Endpoint
	if index == Direct {
		verify = verify.WithWholeDirect()
		owner = e
	} else {
		verify = verify.WithWholeRelay()
	}
	var frames [directBurst]ForwardDatagram
	slot, replaceable := p.carrier.(*CarrierSlot)
	for {
		n := 1
		var revision carrierRevision
		var err error
		if replaceable {
			n, revision, err = slot.receiveFrames(e.ctx, owner, false, frames[:])
		} else {
			frames[0].Data, err = p.carrier.Receive(e.ctx)
		}
		if err != nil {
			e.fail(index)
			return
		}
		e.receiveTurn(index, p, frames[:n], revision, verify)
	}
}

// authenticate outside the endpoint lock. a probe can change the very
// next data packet's eligibility, so assemble in runs between probes.
func (e *Endpoint) receiveTurn(index int, p *path, frames []ForwardDatagram, revision carrierRevision, verify tunnelv1.PeerPacketAuth) {
	var ready [directBurst]queuedPacket
	start, count := 0, 0
	for i := range frames {
		frame := &frames[i]
		packet := frame.packet
		// only the nominated reader checked the endpoint key. a relay
		// envelope proves delivery, never the inner MAC.
		if index != Direct || frame.nominated == nil {
			frame.packet = tunnelv1.PeerPacket{}
			if index < relayPathCount && len(frame.Data) > tunnelv1.MaxPeerFrameBytes && frame.source == nil && revision.datagrams() == nil {
				continue
			}
			var ok bool
			packet, ok = authenticatePacket(frame.Data, verify, e.config.Role, index)
			if !ok {
				continue
			}
			frame.packet = packet
		}
		if index == Direct {
			e.config.ObservePacket.packet(DirectUDP, Received, packet)
		}
		if packet.Kind == tunnelv1.PeerData {
			continue
		}
		count += e.assembleInput(p, revision, frames[start:i], ready[count:])
		e.receiveProbe(index, p, frame, revision)
		start = i + 1
	}
	count += e.assembleInput(p, revision, frames[start:], ready[count:])
	releaseDatagrams(frames)
	if count > 0 {
		e.publishInput(index, p, ready[:count])
	}
}

func (e *Endpoint) receiveProbe(index int, p *path, frame *ForwardDatagram, revision carrierRevision) {
	packet := frame.packet
	e.mu.Lock()
	p.refreshRevisionLocked()
	if packet.BindingGeneration != uint64(e.binding.Generation) || p.revision != revision {
		e.mu.Unlock()
		return
	}
	p.stats.ReceivedFrames++
	if packet.Kind == tunnelv1.PeerProbeReply {
		e.probeReplyLocked(index, packet, revision, frame.Data, time.Now())
		e.mu.Unlock()
		return
	}
	reply := tunnelv1.PeerPacket{BindingGeneration: packet.BindingGeneration, Kind: tunnelv1.PeerProbeReply, Sequence: e.seq.Add(1), Total: packet.Total, Payload: packet.Payload}
	queued := e.enqueueLocked(index, reply, revision)
	// the publisher's opening probe can precede registration or the
	// first authenticated frame on a passive WSS stream.
	// on the first ordinary probe, send one fresh challenge after the reply.
	// only its authenticated round trip can make this path healthy.
	if queued && packet.Total == 16 && index < relayPathCount && e.config.Role == 1 &&
		e.config.PathSelection == pathselection.Auto && e.bindingActive && p.ack.IsZero() &&
		!p.quality.peerProbed {
		if _, installed := revision.packetCarrier(index); installed {
			p.quality.peerProbed = true
			e.probeLocked(index, time.Now())
		}
	}
	depth := p.queue.count
	e.mu.Unlock()
	if queued {
		yieldPacketBurst(depth, packetQueue)
	}
}

func authenticatePacket(frame []byte, verify tunnelv1.PeerPacketAuth, role uint8, index int) (tunnelv1.PeerPacket, bool) {
	packet, err := verify.Verify(frame)
	if err != nil || packet.Sender == role || int(packet.Path) != index {
		return packet, false
	}
	return packet, true
}

func (e *Endpoint) assembleInput(p *path, revision carrierRevision, frames []ForwardDatagram, dst []queuedPacket) int {
	if len(frames) == 0 {
		return 0
	}
	direct := p == e.paths[Direct]
	mu := e.inputLock(direct)
	mu.Lock()
	defer mu.Unlock()
	if e.ctx != nil && revision.slot != nil {
		revision.slot.mu.Lock()
		defer revision.slot.mu.Unlock()
		if !revision.availableLocked() {
			return 0
		}
	}
	count := 0
	for i := range frames {
		frame := &frames[i]
		packet := frame.packet
		if packet.Kind == 0 {
			continue
		}
		if e.ctx != nil {
			if packet.BindingGeneration != uint64(e.binding.Generation) {
				continue
			}
			if direct {
				p.stats.ReceivedFrames++
			} else {
				p.relayReceived++
			}
			if !e.bindingActive || e.ctx.Err() != nil || direct && !e.directLiveLocked(time.Now(), revision) {
				continue
			}
		}
		e.assembleLocked(p, packet, revision, frame, &dst[count])
		if dst[count].data != nil {
			count++
		}
	}
	return count
}

func (e *Endpoint) assembleLocked(p *path, packet tunnelv1.PeerPacket, revision carrierRevision, frame *ForwardDatagram, dst *queuedPacket) {
	if packet.Sequence < p.highest && p.highest-packet.Sequence >= reassemblySlots {
		return
	}
	p.highest = max(p.highest, packet.Sequence)
	slot := packet.Sequence % reassemblySlots
	if p.complete[slot] == packet.Sequence {
		return
	}
	input := queuedPacket{data: packet.Payload, revision: revision, epoch: e.bindingEpoch, direct: p == e.paths[Direct]}
	f := &p.fragments[slot]
	switch {
	case len(packet.Payload) != int(packet.Total):
		// only incomplete packets need storage in the ring. either piece
		// can arrive first; reuse the slot's bytes, never its presence bits.
		if f.sequence != packet.Sequence || f.revision != revision {
			if f.data == nil {
				f.data = packetBuffers.Get().(*packetBuffer)
			}
			f.sequence, f.revision, f.total, f.mask = packet.Sequence, revision, packet.Total, 0
		}
		if f.total != packet.Total {
			return
		}
		copy(f.data[int(packet.Fragment)*tunnelv1.PeerFragmentBytes:], packet.Payload)
		f.mask |= 1 << packet.Fragment
		if f.mask != 3 {
			return
		}
		// the queue can hold this packet across multiple turns of the ring.
		input.buffer, input.data = f.data, f.data[:f.total:f.total]
		*f = fragment{}
	case frame.nominated != nil:
		input.buffer, frame.nominated = frame.nominated, nil
	case frame.record != nil:
		input.buffer, frame.record = frame.record, nil
	case frame.stream != nil:
		input.buffer, frame.stream = frame.stream, nil
	default:
		// an unowned frame is borrowed until the next read.
		buf := packetBuffers.Get().(*packetBuffer)
		input.buffer, input.data = buf, buf[:len(packet.Payload):len(packet.Payload)]
		copy(input.data, packet.Payload)
	}
	// a whole packet can supersede an incomplete one in this slot.
	f.release()
	p.complete[slot] = packet.Sequence
	*dst = input
}

func (e *Endpoint) publishInput(index int, p *path, packets []queuedPacket) {
	n, _ := e.input.Push(packets)
	if n == len(packets) {
		return
	}
	if index == Direct {
		e.mu.Lock()
		p.stats.DroppedFrames += uint64(len(packets) - n)
		e.mu.Unlock()
	} else {
		e.relayInput.Lock()
		p.relayDropped += uint64(len(packets) - n)
		e.relayInput.Unlock()
	}
	for _, input := range packets[n:] {
		input.release()
		if observe := e.config.ObservePacket; observe != nil {
			if carrier, ok := input.revision.packetCarrier(index); ok {
				// the input queue rejected the complete inner packet, even
				// when the last fragment was only a short tail.
				observe(PacketEvent{carrier, uint8(index), ReceiveDropped, tunnelv1.PeerData, len(input.data)})
			}
		}
	}
}

func (e *Endpoint) Close() error {
	e.once.Do(func() {
		e.cancel()
		e.wait.Wait()
		e.input.Discard(queuedPacket.release)
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, p := range e.paths {
			if p != nil {
				releaseFrames(p.queue.frames)
				p.queue.count = 0
				for i := range p.fragments {
					p.fragments[i].release()
				}
			}
		}
	})
	return e.err
}

func (e *Endpoint) SetReadDeadline(t time.Time) error  { e.read.set(t); return nil }
func (e *Endpoint) SetWriteDeadline(t time.Time) error { e.write.set(t); return nil }
func (e *Endpoint) SetDeadline(t time.Time) error {
	e.read.set(t)
	e.write.set(t)
	return nil
}

type deadline struct {
	mu      sync.Mutex
	at      time.Time
	changed chan struct{}
}

func (d *deadline) set(at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = at
	close(d.changed)
	d.changed = make(chan struct{})
}

func (d *deadline) expired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.at.IsZero() && !time.Now().Before(d.at)
}

func (d *deadline) snapshot() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.at, d.changed
}

// a nil channel disables the timer case while an unset deadline can still
// wake the caller through changed.
type deadlineTimer struct {
	C     <-chan time.Time
	timer *time.Timer
}

func (t deadlineTimer) Stop() {
	if t.timer != nil {
		t.timer.Stop()
	}
}

func (d *deadline) wait() (deadlineTimer, <-chan struct{}) {
	at, changed := d.snapshot()
	if at.IsZero() {
		return deadlineTimer{}, changed
	}
	timer := time.NewTimer(time.Until(at))
	return deadlineTimer{timer.C, timer}, changed
}
