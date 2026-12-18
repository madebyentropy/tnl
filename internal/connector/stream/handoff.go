package stream

import (
	"context"
	"errors"
	"net"
	"sync"
)

// only returned before reserving a use, touching local or opening a stream.
var errWithdrawn = errors.New("connector: service run withdrawn")

// a listener or SDK session keeps one current peer. only the supervisor
// replaces it. an old peer owns its renewals and admitted streams until they
// finish, independently of the next peer's authority and cleanup budget.
type peerSet struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{}
	owner  *connectorCleanup

	mu          sync.Mutex
	connection  *connectorConnection
	demand      chan struct{}
	changed     chan struct{}
	unavailable error
	inUse       int
	limit       int
	operation   error
	cleanup     error
}

func newPeerSet(ctx context.Context, first *connectorConnection, config Config) *peerSet {
	life, cancel := context.WithCancelCause(ctx)
	s := &peerSet{ctx: life, cancel: cancel, done: make(chan struct{}), connection: first,
		demand: make(chan struct{}, 1), changed: make(chan struct{}), limit: config.MaxConnections, owner: first.cleanup}
	go s.supervise(first, config)
	return s
}

func (s *peerSet) supervise(current *connectorConnection, config Config) {
	defer close(s.done)
	signer := current.signer
	var retiring sync.WaitGroup
	defer retiring.Wait()
	unavailable := func(err error) {
		// a failed replacement must not cancel admitted work on an older
		// peer. reject new arrivals until those streams finish or are revoked.
		s.mu.Lock()
		s.unavailable = err
		close(s.changed)
		s.mu.Unlock()
		retiring.Wait()
		s.cancel(err)
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-current.ctx.Done():
			if !channelClosed(current.withdrawn) {
				if current.cleanup != s.owner {
					// a failed replacement cannot wait for the older streams to
					// finish before retiring its own pair.
					s.mu.Lock()
					s.connection = nil
					s.mu.Unlock()
					retiring.Go(func() { s.closePeer(current) })
				}
				unavailable(context.Cause(current.ctx))
				return
			}
		case <-current.withdrawn:
		}
		if s.ctx.Err() != nil {
			return
		}
		old := current
		if old.cleanup == s.owner {
			s.owner = newConnectorCleanup(s.ctx, config.CleanupContext)
		}
		retiring.Go(func() { s.retire(old) })
		s.mu.Lock()
		s.connection = nil
		s.mu.Unlock()
		if config.ObserveWithdrawal != nil {
			config.ObserveWithdrawal(old.drainUntil)
		}
		if stdioOperationFor(s.ctx) != nil {
			// stdio owns one stream. there is no next socket to prepare.
			s.mu.Lock()
			s.unavailable = errWithdrawn
			close(s.changed)
			s.mu.Unlock()
			return
		}
		if old.run.Pinned || config.PublisherIdentityID != "" {
			unavailable(errWithdrawn)
			return
		}
		// selection can start compute. retire the old peer immediately, but
		// keep an idle listener asleep until a new local socket needs it.
		select {
		case <-s.ctx.Done():
			return
		case <-s.demand:
		}
		setup, stop := context.WithTimeout(s.ctx, connectorSetupTimeout)
		// replacement setup and peer failure are local stops. borrow the
		// installed connector's cleanup budget only on an actual shutdown.
		config.cleanup = newConnectorCleanup(s.ctx, func() context.Context {
			if s.ctx.Err() != nil {
				return s.owner.context()
			}
			return s.owner.base
		})
		next, err := prepareConnectorConnection(s.ctx, setup, config, signer)
		stop()
		if err != nil {
			config.cleanup.close()
			unavailable(err)
			return
		}
		s.mu.Lock()
		s.connection = next
		s.demand = make(chan struct{}, 1)
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
		current = next
	}
}

func channelClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func (s *peerSet) retire(p *connectorConnection) {
	// after withdrawal no Add can pass the admission lock. leave the old
	// serving context alive for exactly the uses which already entered.
	drain, stop := context.WithDeadline(s.ctx, p.drainUntil)
	joined := make(chan struct{})
	interrupt := context.AfterFunc(drain, func() {
		defer close(joined)
		p.cancel(context.Cause(drain))
	})
	p.uses.Wait()
	if !interrupt() {
		<-joined
	}
	stop()
	s.closePeer(p)
}

func (s *peerSet) closePeer(p *connectorConnection) {
	operation, cleanup := p.close(p.cleanup.context())
	p.cleanup.close()
	s.mu.Lock()
	s.operation = errors.Join(s.operation, operation)
	s.cleanup = errors.Join(s.cleanup, cleanup)
	s.mu.Unlock()
}

func (s *peerSet) Forward(ctx context.Context, local net.Conn) error {
	s.mu.Lock()
	if s.limit > 0 && s.inUse >= s.limit {
		s.mu.Unlock()
		return ErrServiceConnection
	}
	s.inUse++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.inUse--; s.mu.Unlock() }()
	for {
		s.mu.Lock()
		current, demand, changed, unavailable := s.connection, s.demand, s.changed, s.unavailable
		s.mu.Unlock()
		if unavailable != nil {
			return unavailable
		}
		if s.ctx.Err() != nil {
			return context.Cause(s.ctx)
		}
		if current != nil {
			if err := current.Forward(ctx, local); err != errWithdrawn {
				return err
			}
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		// a withdrawal can race the supervisor clearing connection. signal
		// only the selection this visitor observed, even after a fast handoff.
		select {
		case demand <- struct{}{}:
		default:
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-s.ctx.Done():
			return context.Cause(s.ctx)
		}
	}
}

func (s *peerSet) close(config Config) (operation, cleanup error) {
	s.cancel(context.Canceled)
	<-s.done
	defer s.owner.close()
	finish := s.owner.context()
	if p := s.connection; p != nil {
		operation, cleanup = p.close(finish)
		if p.cleanup != s.owner {
			p.cleanup.close()
		}
	}
	return errors.Join(s.operation, operation), errors.Join(s.cleanup, cleanup, config.Control.Close(finish))
}
