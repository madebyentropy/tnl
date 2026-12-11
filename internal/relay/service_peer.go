package relay

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"go.opentelemetry.io/otel/trace"
)

type servicePeerCarrierKey struct {
	session *tunnel.Session
	peer    string
	slot    uint8
}

// reservations belong to this exact ingress transport, peer, and carrier
// revision. replacing the bridge cannot inherit any of its capacity.
type servicePeerCarrier struct {
	header     tunnelv1.ServiceForwardingHeader
	connection *serviceConnection
	cancel     context.CancelFunc
	mu         sync.Mutex
	visitors   map[string]struct{}
	changed    chan struct{}
	closed     bool
	revision   uint64
}

func (a *ForwardingAcceptor) forwardPeerCarrier(ctx context.Context, incoming *tunnel.IncomingServiceForwardingStream) (result error) {
	h := incoming.Header
	operation := observability.OpRelayOpenPeerConnection
	var endSpan func(error)
	if h.Peer.Mode != tunnelv1.ServicePeerCarrier {
		operation = observability.OpRelayPeerCommand
		if h.Peer.Mode == tunnelv1.ServicePeerReserve || h.Peer.Mode == tunnelv1.ServicePeerReserveBatch {
			operation = observability.OpRelayReservePeerVisitors
		}
		ctx, endSpan = observability.Start(ctx, "relay.peer_command")
	} else {
		ctx, endSpan = observability.Start(ctx, "relay.open_peer_connection")
	}
	finishOpen := startOperation(ctx, a.observer, operation)
	diagnostic := newForwardingDiagnostic(trace.SpanContextFromContext(ctx), h)
	started, opened := time.Now(), false
	var rejected error
	defer func() {
		diagnostic.elapsed = time.Since(started)
		result = diagnostic.finish(result)
		if diagnostic.operation == nil {
			diagnostic.operation = rejected
		}
		if !opened {
			finishOpen(errors.Join(result, rejected))
			endSpan(errors.Join(result, rejected))
		}
		if result == nil && rejected != nil && ctx.Err() == nil && a.observeClose != nil {
			a.observeClose(&diagnostic)
		}
	}()
	reject := func(code tunnelv1.ErrorCode) error {
		rejected = &tunnel.ProtocolError{Code: code}
		return incoming.Reject(code)
	}
	var release func()
	defer func() {
		diagnostic.cleanup = errors.Join(diagnostic.cleanup, incoming.Stream().Close())
		if release != nil {
			release()
		}
	}()
	key := servicePeerCarrierKey{incoming.OwnerSession(), h.Peer.PeerID, h.ConnectionSlot}
	if h.Peer.Mode != tunnelv1.ServicePeerCarrier {
		diagnostic.step = "peer_command"
		code, err := a.peerCarrierCommand(key, incoming)
		if code != "" {
			rejected = &tunnel.ProtocolError{Code: code}
		}
		return err
	}
	lease := a.currentLease()
	connection, ok := a.registry.candidate(h, lease, a.now())
	if !ok {
		return reject(tunnelv1.StaleConnectionAssignment)
	}
	path := tunnelv1.ServiceNetworkPath{Version: 1}
	if h.NetworkPath != nil {
		path = *h.NetworkPath
	}
	// this exact process lease passed the candidate check.
	path.RelayRegion = lease.Region
	h.NetworkPath = &path
	diagnostic.step = "open_publisher_stream"
	publisher, accepted, code, err := connection.openForwarding(ctx, h, publisherPeerOpen)
	if code != "" {
		return errors.Join(reject(code), err)
	}
	defer func() { diagnostic.cleanup = errors.Join(diagnostic.cleanup, publisher.Close()) }()
	if !accepted {
		return reject(tunnelv1.InvalidMessage)
	}
	life, cancel := context.WithCancel(ctx)
	rc := &servicePeerCarrier{header: h, connection: connection, cancel: cancel, visitors: make(map[string]struct{}), changed: make(chan struct{}), revision: h.Peer.Revision}
	a.peerMu.Lock()
	if a.peers == nil {
		a.peers = make(map[servicePeerCarrierKey]*servicePeerCarrier)
	}
	old := a.peers[key]
	if old != nil && old.revision >= h.Peer.Revision {
		a.peerMu.Unlock()
		cancel()
		return reject(tunnelv1.StaleConnectionAssignment)
	}
	a.peers[key] = rc
	if a.peerOwners == nil {
		a.peerOwners = make(map[*servicePeerCarrier]struct{})
	}
	a.peerOwners[rc] = struct{}{}
	a.peerMu.Unlock()
	if old != nil {
		old.cancel()
	}
	// physical stream closure and watcher joins precede capacity return.
	release = func() {
		cancel()
		a.peerMu.Lock()
		if a.peers[key] == rc {
			delete(a.peers, key)
		}
		a.peerMu.Unlock()
		rc.mu.Lock()
		rc.closed = true
		for id := range rc.visitors {
			rc.releaseVisitorLocked(a, id)
		}
		rc.mu.Unlock()
		a.peerMu.Lock()
		delete(a.peerOwners, rc)
		a.peerMu.Unlock()
	}
	diagnostic.step = "ack_ingress"
	if err := incoming.AcceptPeer(); err != nil {
		return err
	}
	opened = true
	diagnostic.acknowledged = time.Since(started)
	finishOpen(nil)
	endSpan(nil)
	interrupted := make(chan struct{})
	var interruptErr error
	stop := context.AfterFunc(life, func() {
		defer close(interrupted)
		interruptErr = errors.Join(incoming.Stream().Reset(1), publisher.Close())
	})
	watched := make(chan struct{})
	defer func() {
		// stop the interrupt before canceling our watcher on normal completion.
		// an interrupt already in progress owns physical cleanup and must join.
		if !stop() {
			<-interrupted
			diagnostic.cleanup = errors.Join(diagnostic.cleanup, interruptErr)
		}
		cancel()
		<-watched
	}()
	go func() {
		defer close(watched)
		for {
			rc.mu.Lock()
			header, changed := rc.header, rc.changed
			rc.mu.Unlock()
			current, valid := a.registry.establishedCarrier(header, a.currentLease(), a.now())
			if !valid || current != connection {
				cancel()
				return
			}
			deadline := header.ExpiresAt
			if header.ServingUntil.Before(deadline) {
				deadline = header.ServingUntil
			}
			delay := min(time.Second, time.Until(deadline))
			timer := time.NewTimer(max(time.Nanosecond, delay))
			select {
			case <-life.Done():
				timer.Stop()
				return
			case <-connection.paths.session.Done():
				timer.Stop()
				cancel()
				return
			case <-changed:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
	_, finishForward := observability.Start(ctx, "relay.forward_peer_connection")
	diagnostic.phase, diagnostic.step = "copy", "copy"
	left, right, observed := copyDiagnosticArguments(incoming.Stream(), publisher)
	diagnostic.copyMethodsObserved = observed
	var leftDoneFirst bool
	copied, err := streamcopy.CopyWithProgress(left, right, nil, nil, func(left bool) { leftDoneFirst = left })
	diagnostic.copyResult = err
	diagnostic.sent, diagnostic.returned = copied.LeftToRight, copied.RightToLeft
	switch {
	case life.Err() != nil:
		diagnostic.closeTrigger = "peer_connection_stopped"
	case leftDoneFirst:
		diagnostic.closeTrigger = "ingress_to_publisher_copy_ended"
	default:
		diagnostic.closeTrigger = "publisher_to_ingress_copy_ended"
	}
	finishForward(err)
	if a.observer != nil {
		a.observer.ObserveRelayPeerTransfer(copied.LeftToRight, copied.RightToLeft, err)
	}
	if cause := context.Cause(life); cause != nil && (muxsession.NormalSessionCloseOnly(err) || failure.Only(err, cause)) {
		return nil
	}
	return err
}

func (a *ForwardingAcceptor) peerCarrierCommand(key servicePeerCarrierKey, incoming *tunnel.IncomingServiceForwardingStream) (tunnelv1.ErrorCode, error) {
	h := incoming.Header
	a.peerMu.Lock()
	rc := a.peers[key]
	a.peerMu.Unlock()
	if rc == nil {
		return tunnelv1.Unavailable, incoming.Reject(tunnelv1.Unavailable)
	}
	if code := rc.applyCommand(a, h); code != "" {
		return code, incoming.Reject(code)
	}
	return "", incoming.Accept()
}

// applyCommand keeps authority checks and reservation changes under the same
// carrier lock. wire acknowledgment follows the committed local result.
func (rc *servicePeerCarrier) applyCommand(a *ForwardingAcceptor, h tunnelv1.ServiceForwardingHeader) tunnelv1.ErrorCode {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	code := tunnelv1.ErrorCode("")
	current, valid := a.registry.candidate(h, a.currentLease(), a.now())
	if h.Peer.Mode == tunnelv1.ServicePeerRenew || h.Peer.Mode == tunnelv1.ServicePeerRelease {
		current, valid = a.registry.establishedCarrier(h, a.currentLease(), a.now())
	}
	if rc.closed || !rc.header.ExpiresAt.After(a.now()) || !rc.header.ServingUntil.After(a.now()) || !valid || current != rc.connection || rc.revision != h.Peer.Revision ||
		rc.header.PublicService.IngressRunID != h.PublicService.IngressRunID || rc.header.PublicService.IngressLeaseRevision != h.PublicService.IngressLeaseRevision {
		code = tunnelv1.StaleConnectionAssignment
	} else {
		switch h.Peer.Mode {
		case tunnelv1.ServicePeerRenew:
			// the new routing observation replaces only its own absolute fence.
			// it does not copy a visitor's deadline into the shared bridge.
			rc.header = h
			close(rc.changed)
			rc.changed = make(chan struct{})
		case tunnelv1.ServicePeerReserve:
			if !rc.reserveVisitorsLocked(a, []string{h.VisitorConnectionID}) {
				code = tunnelv1.CapacityExceeded
			}
		case tunnelv1.ServicePeerReserveBatch:
			if !rc.reserveVisitorsLocked(a, h.Peer.VisitorConnectionIDs) {
				code = tunnelv1.CapacityExceeded
			}
		case tunnelv1.ServicePeerRelease:
			rc.releaseVisitorLocked(a, h.VisitorConnectionID)
		default:
			code = tunnelv1.InvalidMessage
		}
	}
	return code
}

// reserveVisitorsLocked publishes a complete set or returns only its pending
// slots. both single and batch commands preserve every earlier charge.
func (rc *servicePeerCarrier) reserveVisitorsLocked(a *ForwardingAcceptor, ids []string) bool {
	added := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, exists := rc.visitors[id]; exists {
			continue
		}
		if _, exists := added[id]; exists {
			continue
		}
		if !a.acquireStream() {
			for range added {
				a.releaseStream()
			}
			return false
		}
		added[id] = struct{}{}
	}
	for id := range added {
		rc.visitors[id] = struct{}{}
	}
	rc.connection.peerReserved.Add(int64(len(added)))
	return true
}

// releaseVisitorLocked also serves physical retirement, after both streams and
// their interrupt/watch workers have joined.
func (rc *servicePeerCarrier) releaseVisitorLocked(a *ForwardingAcceptor, id string) {
	if _, exists := rc.visitors[id]; exists {
		delete(rc.visitors, id)
		a.releaseStream()
		rc.connection.peerReserved.Add(-1)
	}
}
