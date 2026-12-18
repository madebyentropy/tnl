package relay

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type ForwardingAcceptorConfig struct {
	ServiceRegistry  *ServiceRegistry
	CurrentLease     func() *LeaseSnapshot
	ClusterSecrets   serverhttp.BearerSecrets
	StreamCapacity   int
	StreamsDelta     func(int)
	CapacityRejected func()
	StreamRejected   func(string)
	Now              func() time.Time
	Report           func(error)
	ObserveClose     func(*ForwardingError)
	Observer         ForwardingObserver
}

// ForwardingAcceptor carries internal visitor streams from ingress to locally
// connected publishers. it never receives the ingress routing table.
type ForwardingAcceptor struct {
	registry         *ServiceRegistry
	snapshot         func() *LeaseSnapshot
	secrets          serverhttp.BearerSecrets
	streams          chan struct{}
	streamsDelta     func(int)
	capacityRejected func()
	streamRejected   func(string)
	now              func() time.Time
	report           func(error)
	observeClose     func(*ForwardingError)
	observer         ForwardingObserver
	peerMu           sync.Mutex
	peers            map[servicePeerCarrierKey]*servicePeerCarrier
	peerOwners       map[*servicePeerCarrier]struct{}
}

func NewForwardingAcceptor(config ForwardingAcceptorConfig) (*ForwardingAcceptor, error) {
	if config.ServiceRegistry == nil || config.CurrentLease == nil || !config.ClusterSecrets.Valid() || config.StreamCapacity <= 0 {
		return nil, errors.New("relay: service registry, current lease, cluster secrets, and positive stream capacity are required")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Report == nil {
		config.Report = func(error) {}
	}
	if config.StreamsDelta == nil {
		config.StreamsDelta = func(int) {}
	}
	if config.CapacityRejected == nil {
		config.CapacityRejected = func() {}
	}
	if config.StreamRejected == nil {
		config.StreamRejected = func(string) {}
	}
	return &ForwardingAcceptor{
		registry: config.ServiceRegistry, snapshot: config.CurrentLease, secrets: config.ClusterSecrets, streams: make(chan struct{}, config.StreamCapacity),
		streamsDelta: config.StreamsDelta, capacityRejected: config.CapacityRejected, streamRejected: config.StreamRejected,
		now: config.Now, report: config.Report, observeClose: config.ObserveClose, observer: config.Observer,
	}, nil
}

func (a *ForwardingAcceptor) currentLease() relayv1.RelayLease { return a.snapshot().Lease() }

func (a *ForwardingAcceptor) Accept(ctx context.Context, transport muxsession.Session) error {
	return a.AcceptSetup(ctx, ctx, transport, func() {})
}

// AcceptSetup separates bounded authentication from the pooled session lifetime.
func (a *ForwardingAcceptor) AcceptSetup(ctx, setup context.Context, transport muxsession.Session, authenticated func()) (result error) {
	if authenticated == nil {
		return errors.New("relay: setup completion callback is required")
	}
	session, _, err := tunnel.Accept(setup, transport, func(_ context.Context, message tunnelv1.Message) error {
		if message.Role != tunnelv1.Ingress || !a.secrets.Matches(message.Credential) {
			return &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}
		}
		return nil
	})
	if err != nil {
		return err
	}
	authenticated()
	packets, err := peer.NewDispatchedSharedSession(ctx, transport)
	if err != nil {
		return errors.Join(err, session.Close())
	}
	defer func() { result = errors.Join(result, packets.Close()) }()
	// bounded concurrent header readers keep one slow ingress stream from
	// blocking others on the same ingress session. accepted streams run independently.
	const headerReaders = 4
	acceptCtx, cancel := context.WithCancel(packets.Context())
	var group sync.WaitGroup
	var mu sync.Mutex
	var shutdownErr error
	retain := func(err error) {
		if err = forwardingOwnerError(acceptCtx, err); err != nil {
			mu.Lock()
			shutdownErr = errors.Join(shutdownErr, err)
			mu.Unlock()
		}
	}
	report := func(err error) {
		if err == nil {
			return
		}
		if acceptCtx.Err() == nil {
			a.report(err)
		} else {
			retain(err)
		}
	}
	defer func() {
		cancel()
		retain(session.Close())
		group.Wait()
		result = errors.Join(result, shutdownErr)
	}()
	stopped := make(chan struct{}, headerReaders)
	for range headerReaders {
		group.Go(func() {
			for {
				incoming, err := session.AcceptIngressForwardingStream(acceptCtx, packets)
				if err != nil {
					var headerErr *tunnel.StreamHeaderError
					if errors.As(err, &headerErr) {
						report(err)
						continue
					}
					retain(err)
					stopped <- struct{}{}
					return
				}
				if acceptCtx.Err() != nil {
					retain(incoming.Stream().Close())
					return
				}
				group.Go(func() {
					if incoming.Header.Kind == tunnelv1.ServicePeerCarrierStream {
						report(a.forwardPeerCarrier(incoming.Context(), incoming, packets))
						return
					}
					report(a.forwardService(incoming.Context(), incoming))
				})
			}
		})
	}
	select {
	case <-acceptCtx.Done():
		return nil
	case <-stopped:
		return nil
	}
}

func forwardingOwnerError(ctx context.Context, err error) error {
	// a packet registration can close before cancellation reaches the
	// forwarding worker. check its result separately from the canceled
	// lifetime stream, retaining the whole diagnostic if either failed.
	if f, ok := err.(*ForwardingError); ok && ctx.Err() != nil {
		if forwardingOwnerError(ctx, f.operation) == nil && forwardingOwnerError(ctx, f.cleanup) == nil {
			return nil
		}
		return err
	}
	if err == nil || muxsession.NormalSessionCloseOnly(err) ||
		ctx.Err() != nil && failure.OnlyAny(err, context.Cause(ctx), io.ErrClosedPipe) {
		return nil
	}
	return err
}

func (a *ForwardingAcceptor) acquireStream() bool {
	select {
	case a.streams <- struct{}{}:
		a.streamsDelta(1)
		return true
	default:
		a.capacityRejected()
		return false
	}
}

func (a *ForwardingAcceptor) releaseStream() {
	<-a.streams
	a.streamsDelta(-1)
}
