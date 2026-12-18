package peer

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// Carrier reserves the registered pair without starting its stream introduction
// deadline. open selects the stream initiator; the other endpoint accepts. the
// first send establishes an initiated stream. reads stay passive until then,
// so preparation cannot race an introduction ahead of the remote registration.
// the accepting side drops sends until its reader accepts the introduction;
// waiting for the initiator must not spend a packet's write deadline.
// Close retires the registration and interrupts setup without closing the
// borrowed outer session.
func (p *StreamPair) Carrier(open bool) *registeredStreamCarrier {
	return &registeredStreamCarrier{pair: p, open: open, ready: make(chan struct{})}
}

type registeredStreamCarrier struct {
	pair  *StreamPair
	open  bool
	once  sync.Once
	live  *SharedStreamCarrier
	err   error
	ready chan struct{}
}

func (c *registeredStreamCarrier) carrier(ctx context.Context, send bool) (*SharedStreamCarrier, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !c.open && send {
		select {
		case <-c.pair.done:
			return nil, net.ErrClosed
		case <-c.ready:
			return c.live, c.err
		default:
			return nil, nil
		}
	}
	if !c.open || send {
		c.once.Do(func() {
			defer close(c.ready)
			if c.open {
				c.live, c.err = c.pair.Open(ctx)
			} else {
				c.live, c.err = c.pair.Accept(ctx)
			}
		})
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-c.pair.done:
		return nil, net.ErrClosed
	case <-c.ready:
	}
	return c.live, c.err
}

func (c *registeredStreamCarrier) Send(ctx context.Context, frame []byte) error {
	// a QUIC peer may be probing across a mixed bridge, or still have
	// size evidence from before the other leg switched to a stream.
	if len(frame) > tunnelv1.MaxPeerFrameBytes {
		if _, err := tunnelv1.ParseRelayPeerPacket(frame); err == nil {
			return ErrFrameDropped
		}
		return tunnelv1.ErrPeerPacket
	}
	_, err := c.sendPackets(ctx, []queuedFrame{{data: frame}})
	return err
}

// the connector stream is retired with its slot. interrupt an entered
// write on removal; its partial prefix can never reach a successor.
func (c *registeredStreamCarrier) SendPacketsBefore(ctx context.Context, frames []ForwardDatagram, until time.Time, retired context.Context) error {
	if len(frames) == 0 || len(frames) > muxsession.DatagramBurst {
		return ErrConfiguration
	}
	if until.IsZero() {
		until = time.Now().Add(time.Second)
	}
	call, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if retired != nil {
		if retired.Err() != nil {
			return ErrFrameDropped
		}
		stop := context.AfterFunc(retired, cancel)
		defer stop()
	}
	return c.forwardPackets(call, frames, frames[0].revision)
}

// never combine a probe with data, or put a whole UDP packet on a stream.
// the retained publisher stream finishes an entered write under its original
// deadline. the next write checks the same source revision again.
func (c *registeredStreamCarrier) forwardPackets(ctx context.Context, ready []ForwardDatagram, revision carrierRevision) error {
	var frames [directBurst]queuedFrame
	submitted := 0
	for len(ready) != 0 {
		n := 0
		for n < min(len(ready), len(frames)) {
			f := &ready[n]
			if f.revision.slot != nil && f.revision != revision {
				return ErrFrameDropped
			}
			packet, ok := f.Header()
			if !ok {
				return tunnelv1.ErrPeerPacket
			}
			if len(f.Data) > tunnelv1.MaxPeerFrameBytes || n != 0 && packet.Kind != tunnelv1.PeerData {
				break
			}
			frames[n] = queuedFrame{data: f.Data, envelope: f, revision: revision, kind: packet.Kind}
			n++
			if packet.Kind != tunnelv1.PeerData {
				break
			}
		}
		if n == 0 {
			ready = ready[1:]
			continue
		}
		sent, err := c.sendPackets(ctx, frames[:n])
		if err != nil && err != ErrFrameDropped {
			return err
		}
		submitted += sent
		ready = ready[n:]
	}
	if submitted == 0 {
		return ErrFrameDropped
	}
	return nil
}

// write only already queued fragments from one endpoint and one revision.
// each fragment retains its own length and MAC. the reader needs no batch
// support, and the writer never replays a partial frame.
type streamBurst [directBurst * (2 + tunnelv1.MaxPeerDeliveryBytes)]byte

var streamBursts = sync.Pool{New: func() any { return new(streamBurst) }}

func (c *registeredStreamCarrier) sendPackets(ctx context.Context, frames []queuedFrame) (int, error) {
	live, err := c.carrier(ctx, true)
	if err != nil {
		return 0, err
	}
	if live == nil {
		return 0, ErrFrameDropped
	}
	return live.sendPackets(ctx, frames, endpointWrite{})
}

// only the endpoint owns both directions for the installation's lifetime.
// interrupt both on cancellation even if the leg owner is stuck in close.
func (c *installedCarrier) watchStream(endpoint context.Context, live *SharedStreamCarrier) {
	c.streamOnce.Do(func() {
		interrupt := func() error { return live.Conn.SetDeadline(time.Now()) }
		stopEndpoint := interruptOnCancel(endpoint, interrupt)
		stopCarrier := interruptOnCancel(c.ctx, interrupt)
		c.joinStream = func() { stopEndpoint(); stopCarrier() }
	})
}

// each turn still installs its own deadline before the final admission.
func (c *installedCarrier) sendStream(e *Endpoint, stream *registeredStreamCarrier, frames []queuedFrame, until time.Time) (int, error) {
	if until.IsZero() {
		return 0, ErrConfiguration
	}
	if deadline, ok := e.ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	ctx := e.ctx
	select {
	case <-stream.ready:
	default:
		// opening the stream can block before there is a connection to interrupt.
		open, cancel := context.WithDeadline(ctx, until)
		stop := interruptOnCancel(c.ctx, func() error { cancel(); return nil })
		defer func() { stop(); cancel() }()
		ctx = open
	}
	live, err := stream.carrier(ctx, true)
	if err != nil {
		return 0, err
	}
	if live == nil {
		return 0, ErrFrameDropped
	}
	c.watchStream(e.ctx, live)
	return live.sendPackets(e.ctx, frames, endpointWrite{endpoint: e, until: until})
}

type endpointWrite struct {
	endpoint *Endpoint
	until    time.Time
}

func (w endpointWrite) submit(ctx context.Context, stream *StreamCarrier, write func() error) error {
	if w.endpoint == nil {
		return stream.sendFramed(ctx, write)
	}
	if err := stream.Conn.SetWriteDeadline(w.until); err != nil {
		return err
	}
	return write()
}

// a turn never crosses a change of epoch, revision or packet kind. setup and
// deadline installation can both outlive the admission that started the turn.
func (e *Endpoint) streamWriteCurrent(frame queuedFrame) bool {
	if e == nil {
		// a retained publisher stream must still belong to this source
		// at submission. once the write starts, finish the frame.
		return frame.revision.available()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ctx.Err() == nil && e.bindingEpoch == frame.epoch && frame.revision.available() &&
		(frame.kind != tunnelv1.PeerData || e.bindingActive)
}

func (f *ForwardDatagram) streamWriteAllowed(header tunnelv1.PeerPacket, dst *PairBinding) bool {
	switch {
	case f == nil:
		return dst.admit(header)
	case f.stream != nil:
		return dst.admitsFrom(header, nil, f.stream.source)
	default:
		return dst.admitsFrom(header, f.source, nil)
	}
}

// these are registration bytes, never TLS ciphertext. a different mode,
// key or delivery always needs the destination's own proof.
func (p *StreamPair) frameTo(dst []byte, frame queuedFrame) (int, error) {
	if frame.envelope.matchesStream(p.binding, frame.data) {
		wire := frame.envelope.wire
		if len(wire) > len(dst) {
			return 0, io.ErrShortBuffer
		}
		return copy(dst, wire), nil
	}
	wire, err := p.auth.SealFrameTo(dst, p.binding.Delivery, frame.data)
	return len(wire), err
}

func (c *SharedStreamCarrier) sendPackets(ctx context.Context, frames []queuedFrame, turn endpointWrite) (int, error) {
	if len(frames) == 0 || len(frames) > directBurst {
		return 0, tunnelv1.ErrPeerPacket
	}
	p := c.pair
	b := streamBursts.Get().(*streamBurst)
	defer streamBursts.Put(b)
	var events [directBurst]PacketEvent
	var headers [directBurst]tunnelv1.PeerPacket
	var sources [directBurst]*ForwardDatagram
	var ends [directBurst]int
	var original [directBurst]int
	count, used := 0, 0
	for index, frame := range frames {
		packet, valid := frame.envelope.parse(frame.data)
		if !valid || !p.binding.matches(packet, p.binding.Role) || len(frames) > 1 && packet.Kind != tunnelv1.PeerData {
			return 0, tunnelv1.ErrPeerPacket
		}
		if !p.binding.admit(packet) {
			continue
		}
		size, err := p.frameTo(b[used:], frame)
		if err != nil {
			return 0, err
		}
		used += size
		ends[count] = used
		original[count] = index
		events[count] = PacketEvent{RelayWSS, packet.Path, Attempted, packet.Kind, len(packet.Payload)}
		packet.Payload = nil
		headers[count] = packet
		sources[count] = frame.envelope
		count++
	}
	if count == 0 {
		return 0, ErrFrameDropped
	}
	if !c.current() {
		return 0, net.ErrClosed
	}
	observe := p.binding.ObservePacket
	if observe != nil {
		for _, event := range events[:count] {
			observe(event)
		}
	}
	written := 0
	err := turn.submit(ctx, c.StreamCarrier, func() error {
		if !c.current() {
			return net.ErrClosed
		}
		for i, header := range headers[:count] {
			if !sources[i].streamWriteAllowed(header, &p.binding) {
				return ErrFrameDropped
			}
		}
		if !turn.endpoint.streamWriteCurrent(frames[0]) {
			return ErrFrameDropped
		}
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if !turn.until.IsZero() && !time.Now().Before(turn.until) {
			return context.DeadlineExceeded
		}
		n, err := writeRecords(c.Conn, b[:used:used], frames, original[:count], ends[:count])
		written = n
		if err == nil && n != used {
			return io.ErrShortWrite
		}
		return err
	})
	sent := 0
	for i, end := range ends[:count] {
		events[i].Stage = SendDropped
		if end <= written {
			sent++
			events[i].Stage = Submitted
		}
		if observe != nil {
			observe(events[i])
		}
	}
	return sent, err
}

func (c *registeredStreamCarrier) Receive(ctx context.Context) ([]byte, error) {
	live, err := c.carrier(ctx, false)
	if err != nil {
		return nil, err
	}
	return live.Receive(ctx)
}

func (c *registeredStreamCarrier) ReceivePackets(ctx context.Context, dst []ForwardDatagram) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	live, err := c.carrier(ctx, false)
	if err != nil {
		return 0, err
	}
	return live.receivePackets(ctx, dst)
}

func (c *installedCarrier) receiveStream(e *Endpoint, stream *registeredStreamCarrier, dst []ForwardDatagram) (int, error) {
	ctx := e.ctx
	select {
	case <-stream.ready:
	default:
		// a passive read can be waiting for the introduction before the
		// connection exists. retirement must interrupt that wait too.
		setup, cancel := context.WithCancel(ctx)
		stop := interruptOnCancel(c.ctx, func() error { cancel(); return nil })
		defer func() { stop(); cancel() }()
		ctx = setup
	}
	live, err := stream.carrier(ctx, false)
	if err != nil {
		return 0, err
	}
	return live.readPackets(e.ctx, dst, c)
}

func (c *registeredStreamCarrier) Close() error { return c.pair.Close() }
