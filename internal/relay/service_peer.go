package relay

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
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
	defer incoming.Stream().Close()
	h := incoming.Header
	key := servicePeerCarrierKey{incoming.OwnerSession(), h.Peer.PeerID, h.ConnectionSlot}
	if h.Peer.Mode != tunnelv1.ServicePeerCarrier {
		return a.peerCarrierCommand(ctx, key, incoming)
	}
	connection, ok := a.registry.candidate(h, a.currentLease(), a.now())
	if !ok {
		return incoming.Reject(tunnelv1.StaleConnectionAssignment)
	}
	if err := connection.paths.beginOpen(); err != nil {
		return incoming.Reject(tunnelv1.Unavailable)
	}
	stream, accepted, err := connection.paths.session.OpenServiceForwardingDelivery(ctx, h)
	publisher, err := connection.paths.finishOpen(stream, err)
	if err != nil {
		return errors.Join(incoming.Reject(tunnelv1.Unavailable), err)
	}
	defer publisher.Close()
	if !accepted {
		return incoming.Reject(tunnelv1.InvalidMessage)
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
		return incoming.Reject(tunnelv1.StaleConnectionAssignment)
	}
	a.peers[key] = rc
	a.peerMu.Unlock()
	if old != nil {
		old.cancel()
	}
	defer func() {
		cancel()
		a.peerMu.Lock()
		if a.peers[key] == rc {
			delete(a.peers, key)
		}
		a.peerMu.Unlock()
		rc.mu.Lock()
		rc.closed = true
		for range rc.visitors {
			a.releaseStream()
			connection.peerReserved.Add(-1)
		}
		clear(rc.visitors)
		rc.mu.Unlock()
	}()
	if err := incoming.AcceptPeer(); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(life, func() { defer close(interrupted); _ = incoming.Stream().Reset(1); _ = publisher.Close() })
	defer func() {
		cancel()
		if !stop() {
			<-interrupted
		}
	}()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			rc.mu.Lock()
			header, changed := rc.header, rc.changed
			rc.mu.Unlock()
			current, valid := a.registry.candidate(header, a.currentLease(), a.now())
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
	copied, err := streamcopy.Copy(incoming.Stream(), publisher)
	cancel()
	<-watched
	if a.observer != nil {
		a.observer.ObserveRelayTransfer(copied.LeftToRight, copied.RightToLeft, err)
	}
	if life.Err() != nil && (muxsession.NormalSessionCloseOnly(err) || errors.Is(err, context.Canceled)) {
		return nil
	}
	return err
}

func (a *ForwardingAcceptor) peerCarrierCommand(ctx context.Context, key servicePeerCarrierKey, incoming *tunnel.IncomingServiceForwardingStream) error {
	h := incoming.Header
	a.peerMu.Lock()
	rc := a.peers[key]
	a.peerMu.Unlock()
	if rc == nil {
		return incoming.Reject(tunnelv1.Unavailable)
	}
	rc.mu.Lock()
	code := tunnelv1.ErrorCode("")
	current, valid := a.registry.candidate(h, a.currentLease(), a.now())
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
			if _, exists := rc.visitors[h.VisitorConnectionID]; !exists {
				if !a.acquireStream() {
					code = tunnelv1.CapacityExceeded
				} else {
					rc.visitors[h.VisitorConnectionID] = struct{}{}
					rc.connection.peerReserved.Add(1)
				}
			}
		case tunnelv1.ServicePeerRelease:
			if _, exists := rc.visitors[h.VisitorConnectionID]; exists {
				delete(rc.visitors, h.VisitorConnectionID)
				a.releaseStream()
				rc.connection.peerReserved.Add(-1)
			}
		default:
			code = tunnelv1.InvalidMessage
		}
	}
	rc.mu.Unlock()
	if code != "" {
		return incoming.Reject(code)
	}
	return incoming.Accept()
}
