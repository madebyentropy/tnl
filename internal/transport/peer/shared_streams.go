package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

const (
	streamIntroductionTimeout = time.Second
	streamIntroductionWorkers = 8
)

// SharedStreams borrows an outer WSS/yamux session. the own-accept constructor
// takes exclusive acceptance; the dispatched constructor accepts introductions
// from a single external acceptor. neither owns the outer session.
type SharedStreams struct {
	session        muxsession.Session
	ctx            context.Context
	cancel         context.CancelFunc
	mu             sync.Mutex
	pairs          map[[16]byte]*StreamPair
	lastGeneration map[[16]byte]uint64
	closed         bool
	wait           sync.WaitGroup
	introductions  sync.WaitGroup
	introSlots     chan struct{}
	opens          sync.WaitGroup
	once           sync.Once
	cleanup        error
}

type StreamPair struct {
	owner       *SharedStreams
	binding     PairBinding
	auth        tunnelv1.PeerDeliveryAuth
	pending     chan *SharedStreamCarrier
	active      *SharedStreamCarrier
	done        chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	opens       sync.WaitGroup
	replay      replayWindow
	destination *CarrierSlot
	closeOnce   sync.Once
	closeErr    error
}

// NewSharedStreams takes ownership of stream acceptance, not of the session.
func NewSharedStreams(parent context.Context, session muxsession.Session) (*SharedStreams, error) {
	s, err := NewDispatchedSharedStreams(parent, session)
	if err != nil {
		return nil, err
	}
	s.wait.Go(s.acceptLoop)
	return s, nil
}

// NewDispatchedSharedStreams opens outgoing streams but never calls AcceptStream.
// its caller must deliver only peer streams through AcceptIntroduction and join
// Close before retiring the outer session.
func NewDispatchedSharedStreams(parent context.Context, session muxsession.Session) (*SharedStreams, error) {
	if session == nil {
		return nil, ErrConfiguration
	}
	ctx, cancel := context.WithCancel(parent)
	s := &SharedStreams{session: session, ctx: ctx, cancel: cancel,
		pairs: make(map[[16]byte]*StreamPair), lastGeneration: make(map[[16]byte]uint64),
		introSlots: make(chan struct{}, streamIntroductionWorkers)}
	s.wait.Go(func() {
		<-ctx.Done()
		s.mu.Lock()
		s.closed = true
		var carriers []*StreamCarrier
		for _, p := range s.pairs {
			if carrier := s.removeLocked(p); carrier != nil {
				carriers = append(carriers, carrier)
			}
		}
		s.lastGeneration = nil
		s.mu.Unlock()
		for _, carrier := range carriers {
			s.recordClose(carrier.Close())
		}
	})
	return s, nil
}

// retain the first independent physical failure without growing an error
// list with each rejected introduction on a long-lived borrowed session.
func (s *SharedStreams) recordClose(err error) {
	if carrierClosePropagation(err) {
		return
	}
	s.mu.Lock()
	if s.cleanup == nil {
		s.cleanup = err
	}
	s.mu.Unlock()
}

// AcceptIntroduction consumes one already classified peer stream. it closes
// rejected, truncated, or canceled introductions; a valid stream is handed to
// its registered pair only after the first tagged frame has been checked.
// callers bound concurrent calls and join them before closing this owner.
func (s *SharedStreams) AcceptIntroduction(ctx context.Context, stream muxsession.Stream) {
	if stream == nil {
		return
	}
	s.acceptIntroduction(ctx, stream)
}

func (s *SharedStreams) Register(b PairBinding) (*StreamPair, error) {
	return s.register(b, nil)
}

func (s *SharedStreams) register(b PairBinding, destination *CarrierSlot) (*StreamPair, error) {
	if !b.valid() {
		return nil, ErrConfiguration
	}
	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	id := b.Delivery.Pair
	if (len(s.pairs) >= sharedMaxPeers && s.pairs[id] == nil) || b.Delivery.Generation <= s.lastGeneration[id] {
		s.mu.Unlock()
		return nil, ErrConfiguration
	}
	var oldCarrier *StreamCarrier
	if old := s.pairs[id]; old != nil {
		oldCarrier = s.removeLocked(old)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	p := &StreamPair{owner: s, binding: b, pending: make(chan *SharedStreamCarrier, 1), done: make(chan struct{}), ctx: ctx, cancel: cancel, destination: destination}
	p.auth = tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, b.Key)
	if b.service {
		p.auth = p.auth.WithServiceBinding()
	}
	s.pairs[id] = p
	s.lastGeneration[id] = b.Delivery.Generation
	s.mu.Unlock()
	if oldCarrier != nil {
		s.recordClose(oldCarrier.Close())
	}
	return p, nil
}

func (s *SharedStreams) removeLocked(p *StreamPair) *StreamCarrier {
	if s.pairs[p.binding.Delivery.Pair] != p {
		return nil
	}
	delete(s.pairs, p.binding.Delivery.Pair)
	p.cancel()
	close(p.done)
	if p.active != nil && p.active.StreamCarrier != nil {
		return p.active.StreamCarrier
	}
	return nil
}

func (s *SharedStreams) acceptLoop() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case s.introSlots <- struct{}{}:
		}
		stream, err := s.session.AcceptStream(s.ctx)
		if err != nil {
			<-s.introSlots
			s.cancel()
			return
		}
		s.introductions.Go(func() {
			defer func() { <-s.introSlots }()
			s.acceptIntroduction(s.ctx, stream)
		})
	}
}

func (s *SharedStreams) acceptIntroduction(ctx context.Context, stream muxsession.Stream) {
	// a blocked introduction holds only one of a fixed number of reader slots.
	introCtx, cancel := context.WithCancel(s.ctx)
	stopParent := context.AfterFunc(ctx, cancel)
	defer func() { stopParent(); cancel() }()
	var closeOnce sync.Once
	closeStream := func() { closeOnce.Do(func() { s.recordClose(stream.Close()) }) }
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(introCtx, func() { closeStream(); close(callbackDone) })
	keep := false
	defer func() {
		if !stop() {
			<-callbackDone
		}
		if !keep {
			closeStream()
		}
	}()
	if err := stream.SetReadDeadline(time.Now().Add(streamIntroductionTimeout)); err != nil {
		return
	}
	var header [tunnelv1.PeerDeliveryHeaderBytes]byte
	_, err := io.ReadFull(stream, header[:])
	if err != nil {
		return
	}
	d, err := tunnelv1.ParsePeerDeliveryHeader(header[:])
	if err != nil {
		return
	}
	s.mu.Lock()
	known := s.pairs[d.Pair]
	allowed := introCtx.Err() == nil && known != nil && known.binding.Delivery == d && known.active == nil
	s.mu.Unlock()
	if !allowed {
		return
	}
	revision := known.forwardRevision()
	sealed, frame, err := known.auth.ReadFrame(stream)
	if err != nil || sealed != d {
		return
	}
	s.mu.Lock()
	p := s.pairs[d.Pair]
	if introCtx.Err() != nil || p == nil || p.binding.Delivery != d || p.active != nil || len(p.pending) != 0 || !p.binding.authentic(frame, 1-p.binding.Role) {
		s.mu.Unlock()
		return
	}
	if err := stream.SetReadDeadline(time.Time{}); err != nil {
		s.mu.Unlock()
		return
	}
	if !p.replay.accept(frame) {
		s.mu.Unlock()
		return
	}
	if p.binding.ObservePacket != nil {
		packet, _ := p.binding.packet(frame, 1-p.binding.Role)
		p.binding.ObservePacket.packet(RelayWSS, Received, packet)
	}
	c := &SharedStreamCarrier{StreamCarrier: &StreamCarrier{Conn: stream}, pair: p, first: frame, firstRevision: revision}
	p.pending <- c // the admission slot was checked under the same lock.
	p.active = c
	keep = true
	s.mu.Unlock()
}

// Open writes the generation header before any framed peer packet. the receiver
// accepts the stream only after the first authenticated delivery frame arrives.
func (p *StreamPair) Open(ctx context.Context) (*SharedStreamCarrier, error) {
	s := p.owner
	s.mu.Lock()
	if s.ctx.Err() != nil || s.pairs[p.binding.Delivery.Pair] != p || p.active != nil {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	// reserve the only active stream while opening outside the lock.
	p.active = &SharedStreamCarrier{pair: p}
	reserved := p.active
	p.opens.Add(1)
	s.opens.Add(1)
	s.mu.Unlock()
	defer p.opens.Done()
	defer s.opens.Done()
	openCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(p.ctx, cancel)
	defer func() { stop(); cancel() }()
	stream, err := s.session.OpenStream(openCtx)
	if err == nil {
		var header [tunnelv1.PeerDeliveryHeaderBytes]byte
		header, err = p.binding.Delivery.Header()
		if err == nil {
			err = stream.SetWriteDeadline(time.Now().Add(streamIntroductionTimeout))
		}
		if err == nil {
			var n int
			n, err = stream.Write(header[:])
			if n != len(header) && err == nil {
				err = io.ErrShortWrite
			}
		}
		if err == nil {
			err = stream.SetWriteDeadline(time.Time{})
		}
	}
	s.mu.Lock()
	valid := s.ctx.Err() == nil && s.pairs[p.binding.Delivery.Pair] == p && p.active == reserved
	if !valid || err != nil {
		if p.active == reserved {
			p.active = nil
		}
		s.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		if stream != nil {
			if cleanup := stream.Close(); !carrierClosePropagation(cleanup) {
				err = errors.Join(err, cleanup)
			}
		}
		return nil, err
	}
	reserved.StreamCarrier = &StreamCarrier{Conn: stream}
	s.mu.Unlock()
	return reserved, nil
}

func (p *StreamPair) Accept(ctx context.Context) (*SharedStreamCarrier, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
		return nil, net.ErrClosed
	case c := <-p.pending:
		select {
		case <-p.done:
			return nil, net.ErrClosed
		default:
		}
		return c, nil
	}
}

func (p *StreamPair) Close() error {
	p.closeOnce.Do(func() {
		s := p.owner
		s.mu.Lock()
		carrier := s.removeLocked(p)
		s.mu.Unlock()
		if carrier != nil {
			p.closeErr = CloseCarrier(carrier)
		}
		p.opens.Wait()
	})
	return p.closeErr
}

func (s *SharedStreams) Close() error {
	s.once.Do(func() { s.cancel(); s.wait.Wait(); s.introductions.Wait(); s.opens.Wait() })
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cleanup
}

// SharedStreamCarrier validates direction, path, revision, and envelope MAC
// before sending and receiving. only endpoints verify the inner session MAC.
// closing it removes only the pair's stream, not the outer session.
type SharedStreamCarrier struct {
	*StreamCarrier
	pair          *StreamPair
	first         []byte
	firstRevision carrierRevision
	readMu        sync.Mutex
	once          sync.Once
	closeErr      error
}

func (c *SharedStreamCarrier) current() bool {
	s := c.pair.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.Err() == nil && s.pairs[c.pair.binding.Delivery.Pair] == c.pair && c.pair.active == c && c.StreamCarrier != nil
}

func (c *SharedStreamCarrier) Send(ctx context.Context, b []byte) error {
	_, err := c.sendPackets(ctx, []queuedFrame{{data: b}}, nil)
	return err
}

func (c *SharedStreamCarrier) Receive(ctx context.Context) ([]byte, error) {
	b, err := c.receive(ctx)
	return b.data, err
}

func (p *StreamPair) forwardRevision() carrierRevision {
	if p.destination != nil {
		return p.destination.Generation()
	}
	return carrierRevision{}
}

func (c *SharedStreamCarrier) receive(ctx context.Context) (queuedFrame, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	s := c.pair.owner
	if !c.current() {
		return queuedFrame{}, net.ErrClosed
	}
	if c.first != nil {
		b := c.first
		c.first = nil
		return queuedFrame{data: b, revision: c.firstRevision}, nil
	}
	stop := interruptOnCancel(ctx, c.Close)
	defer stop()
	for {
		revision := c.pair.forwardRevision()
		d, b, err := c.pair.auth.ReadFrame(c.StreamCarrier.Conn)
		if err != nil {
			// yamux CloseRead wakes a blocked read with this exact sentinel.
			// a live pair's reset, a typed remote reset and joined errors
			// still belong to the forwarding operation.
			if err == yamux.ErrStreamReset && (ctx.Err() != nil || c.pair.ctx.Err() != nil) {
				return queuedFrame{}, net.ErrClosed
			}
			return queuedFrame{}, err
		}
		if d != c.pair.binding.Delivery {
			return queuedFrame{}, tunnelv1.ErrPeerPacket
		}
		if !c.current() {
			return queuedFrame{}, net.ErrClosed
		}
		packet, authentic := c.pair.binding.packet(b, 1-c.pair.binding.Role)
		if !authentic {
			return queuedFrame{}, tunnelv1.ErrPeerPacket
		}
		s.mu.Lock()
		accepted := s.pairs[c.pair.binding.Delivery.Pair] == c.pair && c.pair.active == c && c.pair.replay.acceptPacket(packet, carrierRevision{})
		s.mu.Unlock()
		if !accepted {
			return queuedFrame{}, tunnelv1.ErrPeerPacket
		}
		// a complete, authenticated frame can arrive during a packet-authority
		// pause. drop it without poisoning the retained stream's framing.
		if !c.pair.binding.admit(packet) {
			continue
		}
		c.pair.binding.ObservePacket.packet(RelayWSS, Received, packet)
		return queuedFrame{data: b, revision: revision}, nil
	}
}

func (c *SharedStreamCarrier) Close() error {
	c.once.Do(func() {
		s := c.pair.owner
		s.mu.Lock()
		if c.pair.active == c {
			c.pair.active = nil
			select {
			case pending := <-c.pair.pending:
				if pending != c {
					c.pair.pending <- pending
				}
			default:
			}
		}
		carrier := c.StreamCarrier
		s.mu.Unlock()
		if carrier != nil {
			c.closeErr = CloseCarrier(carrier)
			s.recordClose(c.closeErr)
		}
	})
	return c.closeErr
}
