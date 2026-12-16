package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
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

	// the first endpoint reader or writer installs both interrupts.
	// drain joins them after the last entered operation.
	streamOnce sync.Once
	joinStream func()
}

// BatchCarrier preserves the registration's ready groups through role-owned
// source and admission checks. close interrupts reads. the caller releases
// every record left in the slice after submission, even on error.
type BatchCarrier interface {
	Carrier
	SendPacketsBefore(context.Context, []ForwardDatagram, time.Time, context.Context) error
	ReceivePackets(context.Context, []ForwardDatagram) (int, error)
}

// only the endpoint's single sender and receiver may borrow these buffers.
// the physical connection is interrupted by endpoint cancellation and by
// carrier close. independent slot callers still supply their own contexts.
type directPacketIO interface {
	owner() *Endpoint
	sendPackets(frames []queuedFrame, until time.Time) (int, error)
	receivePackets([]ForwardDatagram) (int, error)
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
	return r.availableLocked()
}

func (r carrierRevision) availableLocked() bool {
	return r.slot == nil || !r.slot.closed && r.slot.current != nil && r.slot.revision == r.revision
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
	if old.joinStream != nil {
		old.joinStream()
	}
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
	if d, ok := c.carrier.(*SharedDatagramCarrier); ok {
		_, err := d.submitFrames(ctx, []queuedFrame{{data: b}}, until, c.ctx, true)
		return s.finishSend(revision, c, err)
	}
	return s.finishSend(revision, c, c.send(ctx, []ForwardDatagram{{Data: b}}, until))
}

func (c *installedCarrier) send(ctx context.Context, frames []ForwardDatagram, until time.Time) error {
	if d, ok := c.carrier.(BatchCarrier); ok {
		return d.SendPacketsBefore(ctx, frames, until, c.ctx)
	}
	var call context.Context
	var cancel context.CancelFunc
	if until.IsZero() {
		call, cancel = context.WithCancel(ctx)
	} else {
		call, cancel = context.WithDeadline(ctx, until)
	}
	stop := context.AfterFunc(c.ctx, cancel)
	err := sendStreamFrames(call, c.carrier, frames)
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
	return frame.detach(), revision, err
}

func (s *CarrierSlot) receive(ctx context.Context, endpoint *Endpoint) (ForwardDatagram, carrierRevision, error) {
	var frames [1]ForwardDatagram
	_, revision, err := s.receiveFrames(ctx, slotReader{direct: endpoint}, frames[:])
	return frames[0], revision, err
}

// only an endpoint's receive loop may borrow an installed reader. an
// independent forwarder owns its own cancellation and replacement policy.
type slotReader struct {
	direct *Endpoint
	relay  *Endpoint
	fixed  bool
}

// wait for the first frame only. one entry protects the ready prefix from
// retirement; each packet still has its own admission and final copy fence.
func (s *CarrierSlot) receiveFrames(ctx context.Context, reader slotReader, frames []ForwardDatagram) (int, carrierRevision, error) {
	for {
		s.mu.Lock()
		revision, changed := carrierRevision{slot: s, revision: s.revision}, s.changed
		c, err := s.enterLocked(ctx, revision)
		s.mu.Unlock()
		if err != nil {
			return 0, carrierRevision{}, err
		}
		if c == nil {
			select {
			case <-ctx.Done():
				return 0, carrierRevision{}, ctx.Err()
			case <-changed:
				continue
			}
		}
		n := 1
		frame := &frames[0]
		if direct := c.directFor(reader.direct); direct != nil {
			n, err = direct.receivePackets(frames)
		} else if stream := c.stream(); stream != nil {
			if reader.relay != nil {
				n, err = c.receiveStream(reader.relay, stream, frames)
			} else {
				n, err = stream.ReceivePackets(ctx, frames)
			}
		} else if d, ok := c.carrier.(BatchCarrier); ok {
			// registration close wakes the read independently of the caller.
			n, err = d.ReceivePackets(ctx, frames)
		} else {
			call, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(c.ctx, cancel)
			frame.Data, err = c.carrier.Receive(call)
			stop()
			cancel()
		}
		c.work.Done()
		if err != nil {
			frame.Release()
			if reader.fixed {
				return 0, carrierRevision{}, err
			}
			s.retire(revision)
			continue
		}
		s.mu.Lock()
		current := !s.closed && s.revision == revision.revision
		s.mu.Unlock()
		if current {
			return n, revision, nil
		}
		releaseDatagrams(frames[:n])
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
