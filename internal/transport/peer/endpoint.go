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
	directBurst       = 8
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
	data     [tunnelv1.MaxPeerPacketBytes]byte
}

type path struct {
	carrier    Carrier
	queue      chan queuedFrame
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
	envelope DatagramEnvelope
	revision carrierRevision
	data     []byte
	buffer   *packetBuffer
	epoch    uint64
	kind     tunnelv1.PeerPacketKind
	probe    uint64
	flushed  chan struct{}
}

type queuedPacket struct {
	data     []byte
	buffer   *packetBuffer
	revision carrierRevision
	endpoint *Endpoint
	epoch    uint64
	direct   bool
}

// one queue entry owns each buffer. senders return it after the carrier has
// finished borrowing the frame; readers return it after the caller-buffer copy.
type packetBuffer [tunnelv1.MaxPeerPacketBytes + tunnelv1.PeerPacketOverhead]byte

var packetBuffers = sync.Pool{New: func() any { return new(packetBuffer) }}

func (b *packetBuffer) release() {
	if b != nil {
		packetBuffers.Put(b)
	}
}

// caller-buffer copy is the input commit. replacement either follows this
// bounded copy or discards the stale candidate, even after dequeue.
func (p queuedPacket) copyTo(b []byte) (int, bool) {
	if p.endpoint != nil {
		if p.direct {
			p.endpoint.mu.Lock()
			defer p.endpoint.mu.Unlock()
		} else {
			p.endpoint.relayInput.Lock()
			defer p.endpoint.relayInput.Unlock()
		}
		if p.endpoint.ctx != nil && p.endpoint.ctx.Err() != nil || !p.endpoint.bindingActive || p.endpoint.bindingEpoch != p.epoch {
			return 0, false
		}
		if p.direct && !p.endpoint.directHealthyLocked(time.Now()) {
			return 0, false
		}
	}
	return p.revision.copyTo(b, p.data)
}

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
	input           chan queuedPacket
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
	e := &Endpoint{config: config, ctx: ctx, cancel: cancel, active: RelayA, challenger: -1, input: make(chan queuedPacket, packetQueue), binding: config.Binding, bindingActive: true}
	e.read.changed, e.write.changed = make(chan struct{}), make(chan struct{})
	for index, carrier := range config.Paths {
		if carrier == nil {
			continue
		}
		p := &path{carrier: carrier, queue: make(chan queuedFrame, packetQueue), failedDone: make(chan struct{})}
		e.paths[index] = p
	}
	if config.Direct != nil {
		e.paths[Direct] = &path{carrier: config.Direct, queue: make(chan queuedFrame, packetQueue), failedDone: make(chan struct{})}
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
	for {
		timer, changed := e.read.wait()
		select {
		case <-e.ctx.Done():
			timer.Stop()
			return 0, nil, net.ErrClosed
		case <-changed:
			timer.Stop()
			continue
		case <-timer.C:
			return 0, nil, os.ErrDeadlineExceeded
		case packet := <-e.input:
			timer.Stop()
			if e.ctx.Err() != nil {
				packet.buffer.release()
				return 0, nil, net.ErrClosed
			}
			if e.read.expired() {
				packet.buffer.release()
				return 0, nil, os.ErrDeadlineExceeded
			}
			n, current := packet.copyTo(b)
			packet.buffer.release()
			if current {
				return n, e.RemoteAddr(), nil
			}
		}
	}
}

func (e *Endpoint) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr != e.RemoteAddr() || len(b) == 0 || len(b) > tunnelv1.MaxPeerPacketBytes {
		return 0, tunnelv1.ErrPeerPacket
	}
	deadline, changed := e.write.snapshot()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if e.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	e.mu.Lock()
	if !e.bindingActive {
		e.mu.Unlock()
		return len(b), nil
	}
	e.chooseLocked()
	index := e.active
	p := e.paths[index]
	drainUntil := e.drainUntil
	revision := p.revision
	generation := uint64(e.binding.Generation)
	stride := tunnelv1.PeerFragmentBytes
	discover := false
	if index < relayPathCount && p.pacer == nil && len(b) > stride && revision.available() {
		// a 64 KiB application write takes over 100 fragments on a stream.
		// give its writer the same bounded turns as a UDP registration.
		p.pacer = newPacketPacer()
		if d := revision.datagrams(); d != nil {
			p.size = &packetSize{relay: d.peer}
			discover = true
		}
	}
	if size := p.size; size != nil && len(b) > stride {
		size.needed = true
		if size.proved(time.Now()) {
			stride = tunnelv1.MaxPeerPacketBytes
		}
	}
	seq := e.seq.Add(1)
	packet := tunnelv1.PeerPacket{BindingGeneration: generation, Kind: tunnelv1.PeerData, Sequence: seq, Total: uint16(len(b)), Payload: b[:min(stride, len(b))]}
	queued := e.enqueueLocked(index, packet, revision)
	if index < relayPathCount && len(b) > stride {
		packet.Fragment, packet.Payload = 1, b[stride:]
		queued = e.enqueueLocked(index, packet, revision) && queued
		// start discovery behind the first complete fragmented packet.
		// a short transfer can finish before the next health tick. retries
		// and renewals still run only on that tick.
		if discover && queued && drainUntil.IsZero() {
			e.probeSizeLocked(index, p, time.Now())
		}
	}
	depth := len(p.queue)
	// pace only after a complete submission. a wakeup never retries the
	// packet or changes its result. deadlines and close use their own bounds.
	var pace *packetPacer
	if queued && depth >= directBurst && (index < relayPathCount || len(b) <= stride) && drainUntil.IsZero() && deadline.IsZero() {
		pace = p.pacer.startLocked()
	}
	e.mu.Unlock()
	if pace != nil {
		pace.wait(&e.mu, e.ctx.Done(), changed, time.Millisecond)
	} else if queued {
		yieldPacketBurst(depth, packetQueue)
	}
	if index == Direct && len(b) > stride {
		packet.Fragment, packet.Payload = 1, b[stride:]
		e.enqueue(index, packet, revision)
	}
	if !drainUntil.IsZero() {
		// closing QUIC also stops connectivity and removes the direct carrier.
		// hand off the close packet before returning to QUIC, while it still
		// owns that path. a blocked sibling must not consume the drain budget.
		ctx, cancel := context.WithDeadline(e.ctx, drainUntil)
		defer cancel()
		if err := e.flush(ctx, p); err != nil {
			return len(b), err
		}
		if d := revision.datagrams(); d != nil {
			return len(b), d.flush(ctx)
		}
	}
	// bounded queues intentionally drop packets; inner QUIC performs recovery.
	return len(b), nil
}

func (e *Endpoint) enqueue(index int, packet tunnelv1.PeerPacket, revision carrierRevision) {
	e.mu.Lock()
	depth := 0
	if e.enqueueLocked(index, packet, revision) {
		depth = len(e.paths[index].queue)
	}
	e.mu.Unlock()
	yieldPacketBurst(depth, packetQueue)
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
	if e.signer == nil {
		signer := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeDirect().WithWholeRelay()
		e.signer = &signer
	}
	buf := packetBuffers.Get().(*packetBuffer)
	frame, err := e.signer.SignTo(buf[:], packet)
	if err != nil {
		buf.release()
		return false
	}
	var probe uint64
	if packet.Kind == tunnelv1.PeerProbe && len(packet.Payload) == 16 {
		probe = packet.Sequence
	}
	select {
	case p.queue <- queuedFrame{revision: revision, data: frame, buffer: buf, epoch: e.bindingEpoch, kind: packet.Kind, probe: probe}:
		p.stats.PeakQueuedFrames = max(p.stats.PeakQueuedFrames, len(p.queue))
		return true
	default:
		buf.release()
		p.stats.DroppedFrames++
		p.stats.QueueDrops++
		if observe := e.config.ObservePacket; observe != nil {
			if carrier, ok := revision.packetCarrier(index); ok {
				observe.packet(carrier, Attempted, packet)
				observe.packet(carrier, SendDropped, packet)
			}
		}
		p.quality.pressure.drop(time.Now(), cap(p.queue))
		return false
	}
}

// the sender is the queue's only consumer. take ready data with the same
// admission and size proof. keep the first different frame (including a flush)
// for the next turn so probes and flushes stay in order.
func (p *path) takeBurstLocked(burst []queuedFrame, first queuedFrame, whole bool) (int, queuedFrame) {
	burst[0] = first
	n := 1
	for first.kind == tunnelv1.PeerData && n < len(burst) && len(p.queue) != 0 {
		next := <-p.queue
		if next.kind != first.kind || next.epoch != first.epoch || next.revision != first.revision || (len(next.data) > tunnelv1.MaxPeerFrameBytes) != whole {
			return n, next
		}
		p.dequeueLocked()
		burst[n] = next
		n++
	}
	return n, queuedFrame{}
}

func (p *path) dequeueLocked() {
	p.quality.pressure.dequeue()
	p.pacer.dequeueLocked(len(p.queue))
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
	var pending queuedFrame
	var burst [directBurst]queuedFrame
	for {
		frame := pending
		if frame.data == nil && frame.flushed == nil {
			select {
			case <-e.ctx.Done():
				return
			case frame = <-p.queue:
			}
		}
		pending = queuedFrame{}
		if frame.flushed != nil {
			e.mu.Lock()
			p.dequeueLocked()
			e.mu.Unlock()
			close(frame.flushed)
			continue
		}
		until := time.Now().Add(e.config.PathTimeout)
		var err error
		count, sent := 1, 0
		e.mu.Lock()
		p.refreshRevisionLocked()
		p.dequeueLocked()
		whole := len(frame.data) > tunnelv1.MaxPeerFrameBytes
		if frame.epoch != e.bindingEpoch || frame.revision != p.revision ||
			index == Direct && !e.directSendAllowedLocked(p, frame, whole) ||
			index < relayPathCount && whole && frame.kind == tunnelv1.PeerData && !p.size.proved(time.Now()) {
			p.stats.DroppedFrames++
			e.mu.Unlock()
			frame.buffer.release()
			continue
		}
		if frame.probe != 0 && !p.quality.start(frame.probe, time.Now()) {
			p.stats.DroppedFrames++
			e.mu.Unlock()
			frame.buffer.release()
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
			if datagrams == nil && !whole && frame.kind == tunnelv1.PeerData {
				stream = entered.stream()
			}
		}
		if direct != nil || datagrams != nil || stream != nil {
			count, pending = p.takeBurstLocked(burst[:], frame, whole)
		}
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
			sent, writeErr = direct.sendPackets(burst[:count], until)
			slot.finishSend(frame.revision, entered, writeErr)
		case datagrams != nil:
			n, writeErr := datagrams.sendPackets(e.ctx, burst[:count], until, entered.ctx)
			sent = n
			slot.finishSend(frame.revision, entered, writeErr)
		case stream != nil && count > 1:
			ctx, cancel := context.WithDeadline(e.ctx, until)
			stop := context.AfterFunc(entered.ctx, cancel)
			n, writeErr := stream.sendPackets(ctx, burst[:count])
			stop()
			cancel()
			sent = n
			slot.finishSend(frame.revision, entered, writeErr)
		case entered != nil:
			if slot.sendEntered(e.ctx, frame.data, frame.revision, entered, until) {
				sent = 1
			}
		}
		for i := 1; i < count; i++ {
			burst[i].buffer.release()
		}
		clear(burst[:count])
		frame.buffer.release()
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
	select {
	case p.queue <- queuedFrame{flushed: done}:
	case <-p.failedDone:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-e.ctx.Done():
		return net.ErrClosed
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
	var previous DatagramEnvelope
	for {
		previous.Release()
		var frame receivedFrame
		var revision carrierRevision
		var err error
		if slot, ok := p.carrier.(*CarrierSlot); ok {
			frame, revision, err = slot.receive(e.ctx, owner)
		} else {
			frame.raw, err = p.carrier.Receive(e.ctx)
		}
		previous = frame.envelope
		if err != nil {
			e.fail(index)
			return
		}
		packet := frame.direct
		if packet.Kind == 0 {
			if index < relayPathCount && len(frame.raw) > tunnelv1.MaxPeerFrameBytes && revision.datagrams() == nil {
				continue
			}
			var ok bool
			packet, ok = authenticatePacket(frame.raw, verify, e.config.Role, index)
			if !ok {
				continue
			}
		}
		if index == Direct {
			e.config.ObservePacket.packet(DirectUDP, Received, packet)
		}
		if packet.Kind == tunnelv1.PeerData {
			e.assemble(p, packet, revision)
			continue
		}
		e.mu.Lock()
		p.refreshRevisionLocked()
		if packet.BindingGeneration != uint64(e.binding.Generation) || p.revision != revision {
			e.mu.Unlock()
			continue
		}
		p.stats.ReceivedFrames++
		if packet.Kind == tunnelv1.PeerProbeReply {
			e.probeReplyLocked(index, packet, revision, frame.raw, time.Now())
		}
		e.mu.Unlock()
		if packet.Kind == tunnelv1.PeerProbe {
			e.enqueue(index, tunnelv1.PeerPacket{BindingGeneration: packet.BindingGeneration, Kind: tunnelv1.PeerProbeReply, Sequence: e.seq.Add(1), Total: packet.Total, Payload: packet.Payload}, revision)
		}
	}
}

func authenticatePacket(frame []byte, verify tunnelv1.PeerPacketAuth, role uint8, index int) (tunnelv1.PeerPacket, bool) {
	packet, err := verify.Verify(frame)
	if err != nil || packet.Sender == role || int(packet.Path) != index {
		return packet, false
	}
	return packet, true
}

func (e *Endpoint) assemble(p *path, packet tunnelv1.PeerPacket, revision carrierRevision) {
	direct := p == e.paths[Direct]
	if direct {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.ctx != nil {
			p.refreshRevisionLocked()
			if packet.BindingGeneration != uint64(e.binding.Generation) || p.revision != revision {
				return
			}
			p.stats.ReceivedFrames++
			if !e.directHealthyLocked(time.Now()) {
				return
			}
		}
	} else {
		e.relayInput.Lock()
		defer e.relayInput.Unlock()
		if e.ctx != nil {
			if packet.BindingGeneration != uint64(e.binding.Generation) || !revision.available() {
				return
			}
			p.relayReceived++
			if !e.bindingActive {
				return
			}
		}
	}
	if packet.Sequence < p.highest && p.highest-packet.Sequence >= reassemblySlots {
		return
	}
	p.highest = max(p.highest, packet.Sequence)
	slot := packet.Sequence % reassemblySlots
	if p.complete[slot] == packet.Sequence {
		return
	}
	payload := packet.Payload
	if len(payload) != int(packet.Total) {
		f := &p.fragments[slot]
		if f.sequence != packet.Sequence || f.revision != revision {
			*f = fragment{sequence: packet.Sequence, revision: revision, total: packet.Total}
		}
		if f.total != packet.Total {
			return
		}
		copy(f.data[int(packet.Fragment)*tunnelv1.PeerFragmentBytes:], payload)
		f.mask |= 1 << packet.Fragment
		if f.mask != 3 {
			return
		}
		payload = f.data[:f.total]
	}
	p.complete[slot] = packet.Sequence
	buf := packetBuffers.Get().(*packetBuffer)
	b := buf[:len(payload):len(payload)]
	copy(b, payload)
	select {
	case e.input <- queuedPacket{data: b, buffer: buf, revision: revision, endpoint: e, epoch: e.bindingEpoch, direct: direct}:
	default:
		buf.release()
		if direct {
			p.stats.DroppedFrames++
		} else {
			p.relayDropped++
		}
		if observe := e.config.ObservePacket; observe != nil {
			if carrier, ok := revision.packetCarrier(int(packet.Path)); ok {
				// the input queue rejected the complete inner packet, even
				// when the last fragment was only a short tail.
				observe(PacketEvent{carrier, ReceiveDropped, packet.Kind, len(payload)})
			}
		}
	}
}

func (e *Endpoint) Close() error {
	e.once.Do(func() {
		e.cancel()
		e.wait.Wait()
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
