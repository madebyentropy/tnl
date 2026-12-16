package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// CarrierSlot owns replaceable delivery for one already-authorized logical path.
// the role owner supplies authority and deadlines; replacement never changes
// either. a missing carrier drops output while inner QUIC recovers its packets.
type CarrierSlot struct {
	replace  sync.Mutex
	mu       sync.Mutex
	current  *installedCarrier
	revision uint64
	changed  chan struct{}
	closed   bool
	once     sync.Once
	err      error
	draining chan struct{} // at most one predecessor, joined before installation
	retired  error         // protected by mu; reported by Close
}

type installedCarrier struct {
	carrier Carrier
	direct  directPacketIO
	consent func() bool
	ctx     context.Context
	cancel  context.CancelFunc
	work    sync.WaitGroup
}

// a relay can wrap a registration in additional source and admission checks.
// its close interrupts reads. sends enter only the bounded scheduler and check
// both the absolute deadline and retirement before transferring ownership.
type forwardingDatagrams interface {
	Carrier
	SendBefore(context.Context, []byte, DatagramEnvelope, time.Time, context.Context) error
	ReceiveOwned(context.Context) ([]byte, DatagramEnvelope, error)
}

// only the endpoint's single sender and receiver may borrow these buffers.
// the physical connection is interrupted by endpoint cancellation and by
// carrier close. independent slot callers still supply their own contexts.
type directPacketIO interface {
	owner() *Endpoint
	sendPackets(frames []queuedFrame, until time.Time) (int, error)
	receivePacket() (tunnelv1.PeerPacket, error)
}

// only the endpoint whose key authenticated the nominated socket can use
// its parsed packets or submit its own signed queue entries without rehashing.
func (c *installedCarrier) directFor(e *Endpoint) directPacketIO {
	if e == nil || c == nil || c.direct == nil || c.direct.owner() != e {
		return nil
	}
	return c.direct
}

func (c *installedCarrier) stream() *registeredStreamCarrier {
	carrier := c.carrier
	if owned, ok := carrier.(*ownedCarrier); ok {
		carrier = owned.Carrier
	}
	stream, _ := carrier.(*registeredStreamCarrier)
	return stream
}

// carrierRevision is a local admission token, not a wire delivery generation.
// the slot identity prevents an equal counter from authorizing another path.
type carrierRevision struct {
	slot     *CarrierSlot
	revision uint64
}

// available means only that this revision still has an installed carrier.
// static carriers retain their existing dispatch and failure handling.
func (r carrierRevision) available() bool {
	if r.slot == nil {
		return true
	}
	r.slot.mu.Lock()
	defer r.slot.mu.Unlock()
	return !r.slot.closed && r.slot.current != nil && r.slot.revision == r.revision
}

func (r carrierRevision) datagrams() *SharedDatagramCarrier {
	if r.slot == nil {
		return nil
	}
	r.slot.mu.Lock()
	defer r.slot.mu.Unlock()
	if r.slot.closed || r.slot.current == nil || r.slot.revision != r.revision {
		return nil
	}
	d, _ := r.slot.current.carrier.(*SharedDatagramCarrier)
	return d
}

// copyTo commits input under the same lock that fences carrier replacement.
// the zero token belongs to an endpoint path with a non-replaceable carrier.
func (r carrierRevision) copyTo(destination, source []byte) (int, bool) {
	if r.slot != nil {
		r.slot.mu.Lock()
		defer r.slot.mu.Unlock()
		if r.slot.closed || r.slot.current == nil || r.slot.revision != r.revision {
			return 0, false
		}
	}
	return copy(destination, source), true
}

// CloseCarrier closes packet delivery and reports cleanup failures, not prior
// remote termination. the caller still owns cancellation and joining entered work.
func CloseCarrier(carrier Carrier) error {
	return carrierCleanupError(carrier.Close())
}

func carrierCleanupError(err error) error {
	if carrierClosePropagation(err) {
		return nil
	}
	return err
}

// stream owners classify their exact joined session termination. a prior remote
// stream reset is also expected here; unrelated and joined cleanup failures remain.
func carrierClosePropagation(err error) bool {
	switch err {
	case nil, context.Canceled, net.ErrClosed, muxsession.ErrClosed, yamux.ErrStreamReset:
		return true
	}
	switch cause := err.(type) {
	case *yamux.GoAwayError:
		return cause != nil && cause.ErrorCode == 0
	case *yamux.StreamError:
		return cause != nil && cause.Remote
	case *quic.StreamError:
		return cause != nil && cause.Remote
	case *muxsession.QUICTransportCloseError, *quic.TransportError,
		*quic.IdleTimeoutError, *quic.HandshakeTimeoutError, *quic.StatelessResetError,
		*quic.VersionNegotiationError, *quic.ApplicationError:
		return false
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		return false
	}
	switch cause := err.(type) {
	case interface{ Unwrap() []error }:
		children := cause.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !carrierClosePropagation(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		child := cause.Unwrap()
		return child != nil && carrierClosePropagation(child)
	default:
		return false
	}
}

func NewCarrierSlot() *CarrierSlot { return &CarrierSlot{changed: make(chan struct{})} }

// Install transfers ownership even when shutdown wins. removal fences new work
// before canceling and joining entered calls. no caller holds a role-state lock
// while installing a carrier. a successful installation retains predecessor
// cleanup failures for Close; a rejected installation returns next's cleanup.
func (s *CarrierSlot) Install(next Carrier) error {
	return s.install(next, nil)
}

func (s *CarrierSlot) install(next Carrier, consent func() bool) error {
	return s.installCarrier(next, consent, nil)
}

func (s *CarrierSlot) installCarrier(next Carrier, consent func() bool, direct directPacketIO) error {
	s.replace.Lock()
	defer s.replace.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if next != nil {
			return errors.Join(net.ErrClosed, CloseCarrier(next))
		}
		return net.ErrClosed
	}
	old, done := s.detachLocked()
	s.mu.Unlock()
	s.drain(old, done)
	// do not publish the successor until every entered predecessor call joined.
	// Close can fence this installation while physical cleanup is outstanding.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if next != nil {
			return errors.Join(net.ErrClosed, CloseCarrier(next))
		}
		return net.ErrClosed
	}
	if next != nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.current = &installedCarrier{carrier: next, direct: direct, consent: consent, ctx: ctx, cancel: cancel}
		s.notifyLocked()
	}
	s.mu.Unlock()
	return nil
}

func (s *CarrierSlot) notifyLocked() {
	s.revision++
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *CarrierSlot) retire(revision carrierRevision) {
	s.mu.Lock()
	if s.closed || revision.slot != s || s.revision != revision.revision {
		s.mu.Unlock()
		return
	}
	old, done := s.detachLocked()
	s.mu.Unlock()
	s.drain(old, done)
}

// Retire fences the current carrier and cancels its borrowers before returning.
// the caller serializes installation. a non-nil channel closes after physical
// cleanup, even if a transport failure started it first. Install and Close join it.
func (s *CarrierSlot) Retire() (<-chan struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	old, done := s.detachLocked()
	if old != nil {
		go s.drain(old, done)
	}
	return done, nil
}

func (s *CarrierSlot) detachLocked() (*installedCarrier, chan struct{}) {
	old := s.current
	s.current = nil
	s.notifyLocked()
	if old != nil {
		old.cancel()
		s.draining = make(chan struct{})
	}
	return old, s.draining
}

// only the caller that removed the carrier owns its close. later removals
// see an empty slot and join that same close outside the dispatch lock.
func (s *CarrierSlot) drain(old *installedCarrier, done chan struct{}) {
	if old == nil {
		if done != nil {
			<-done
		}
		return
	}
	err := CloseCarrier(old.carrier)
	old.work.Wait()
	s.mu.Lock()
	if err != nil {
		s.retired = errors.Join(s.retired, err)
	}
	s.draining = nil
	close(done)
	s.mu.Unlock()
}

// Generation returns an opaque local revision for observation and admission.
// it is independent of the authenticated wire delivery generation.
func (s *CarrierSlot) Generation() carrierRevision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return carrierRevision{slot: s, revision: s.revision}
}

// InstalledContext ends when this physical carrier retires, including on a
// send or receive failure. a replacement always has a separate lifetime.
func (s *CarrierSlot) InstalledContext() (context.Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.current == nil {
		return nil, false
	}
	return s.current.ctx, true
}

// enter and retirement share the lock; work cannot be added after removal.
func (s *CarrierSlot) enter(ctx context.Context, revision carrierRevision) (*installedCarrier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enterLocked(ctx, revision)
}

func (s *CarrierSlot) enterLocked(ctx context.Context, revision carrierRevision) (*installedCarrier, error) {
	if revision.slot != s {
		return nil, ErrConfiguration
	}
	if s.closed {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.current == nil || s.revision != revision.revision {
		return nil, nil
	}
	s.current.work.Add(1)
	return s.current, nil
}

// trackForward joins an entered publisher write without canceling it when its
// source is removed. the caller retains its original timeout and authority.
func (s *CarrierSlot) trackForward(ctx context.Context, revision carrierRevision) (func(), error) {
	c, err := s.enter(ctx, revision)
	if c == nil {
		return nil, err
	}
	return sync.OnceFunc(c.work.Done), nil
}

func (s *CarrierSlot) Send(ctx context.Context, b []byte) error {
	return s.sendRevision(ctx, b, s.Generation())
}

func (s *CarrierSlot) sendRevision(ctx context.Context, b []byte, revision carrierRevision) error {
	return s.sendRevisionBefore(ctx, b, revision, time.Time{})
}

func (s *CarrierSlot) sendRevisionBefore(ctx context.Context, b []byte, revision carrierRevision, until time.Time) error {
	c, err := s.enter(ctx, revision)
	if c == nil {
		return err
	}
	s.sendEntered(ctx, b, revision, c, until)
	return nil
}

// a failed send retires only this revision. the slot stays usable, but the
// endpoint must not count the failed call as a successful submission.
func (s *CarrierSlot) sendEntered(ctx context.Context, b []byte, revision carrierRevision, c *installedCarrier, until time.Time) bool {
	return s.finishSend(revision, c, c.send(ctx, b, DatagramEnvelope{}, until))
}

func (c *installedCarrier) send(ctx context.Context, b []byte, envelope DatagramEnvelope, until time.Time) error {
	if d, ok := c.carrier.(*SharedDatagramCarrier); ok && envelope.source == nil {
		return d.sendBefore(ctx, b, until, c.ctx)
	}
	if d, ok := c.carrier.(forwardingDatagrams); ok {
		return d.SendBefore(ctx, b, envelope, until, c.ctx)
	}
	var call context.Context
	var cancel context.CancelFunc
	if until.IsZero() {
		call, cancel = context.WithCancel(ctx)
	} else {
		call, cancel = context.WithDeadline(ctx, until)
	}
	stop := context.AfterFunc(c.ctx, cancel)
	err := c.carrier.Send(call, b)
	stop()
	cancel()
	return err
}

func (s *CarrierSlot) finishSend(revision carrierRevision, c *installedCarrier, err error) bool {
	c.work.Done()
	if err != nil && err != ErrFrameDropped {
		s.retire(revision)
	}
	return err == nil
}

func (s *CarrierSlot) Receive(ctx context.Context) ([]byte, error) {
	b, _, err := s.receiveRevision(ctx)
	return b, err
}

func (s *CarrierSlot) receiveRevision(ctx context.Context) ([]byte, carrierRevision, error) {
	frame, revision, err := s.receive(ctx, nil)
	return frame.raw, revision, err
}

// a nominated reader returns an authenticated packet. all other carriers
// return raw bytes for the endpoint to verify, including after replacement.
type receivedFrame struct {
	raw      []byte
	envelope DatagramEnvelope
	direct   tunnelv1.PeerPacket
}

func (s *CarrierSlot) receive(ctx context.Context, endpoint *Endpoint) (receivedFrame, carrierRevision, error) {
	return s.receiveCarrier(ctx, endpoint, false)
}

func (s *CarrierSlot) receiveCarrier(ctx context.Context, endpoint *Endpoint, fixed bool) (receivedFrame, carrierRevision, error) {
	for {
		s.mu.Lock()
		revision, changed := carrierRevision{slot: s, revision: s.revision}, s.changed
		c, err := s.enterLocked(ctx, revision)
		s.mu.Unlock()
		if err != nil {
			return receivedFrame{}, carrierRevision{}, err
		}
		if c == nil {
			select {
			case <-ctx.Done():
				return receivedFrame{}, carrierRevision{}, ctx.Err()
			case <-changed:
				continue
			}
		}
		var frame receivedFrame
		if direct := c.directFor(endpoint); direct != nil {
			frame.direct, err = direct.receivePacket()
		} else if d, ok := c.carrier.(forwardingDatagrams); ok {
			// registration close wakes the read independently of the caller.
			frame.raw, frame.envelope, err = d.ReceiveOwned(ctx)
		} else {
			call, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(c.ctx, cancel)
			frame.raw, err = c.carrier.Receive(call)
			stop()
			cancel()
		}
		c.work.Done()
		if err != nil {
			if fixed {
				return receivedFrame{}, carrierRevision{}, err
			}
			s.retire(revision)
			continue
		}
		s.mu.Lock()
		current := !s.closed && s.revision == revision.revision
		s.mu.Unlock()
		if current {
			return frame, revision, nil
		}
		frame.envelope.Release()
	}
}

func (s *CarrierSlot) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		old, done := s.detachLocked()
		s.mu.Unlock()
		// fence dispatch before joining a concurrent replacement's cleanup.
		s.replace.Lock()
		s.drain(old, done)
		s.err = s.retired
		s.replace.Unlock()
	})
	return s.err
}
