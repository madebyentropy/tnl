package relay

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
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
	var release func()
	defer func() {
		result = errors.Join(result, incoming.Stream().Close())
		if release != nil {
			release()
		}
	}()
	h := incoming.Header
	key := servicePeerCarrierKey{incoming.OwnerSession(), h.Peer.PeerID, h.ConnectionSlot}
	if h.Peer.Mode != tunnelv1.ServicePeerCarrier {
		return a.peerCarrierCommand(ctx, key, incoming)
	}
	lease := a.currentLease()
	connection, ok := a.registry.candidate(h, lease, a.now())
	if !ok {
		return incoming.Reject(tunnelv1.StaleConnectionAssignment)
	}
	path := tunnelv1.ServiceNetworkPath{Version: 1}
	if h.NetworkPath != nil {
		path = *h.NetworkPath
	}
	// this exact process lease passed the candidate check.
	path.RelayRegion = lease.Region
	h.NetworkPath = &path
	if err := connection.paths.beginOpen(); err != nil {
		return incoming.Reject(tunnelv1.Unavailable)
	}
	stream, accepted, err := connection.paths.session.OpenServiceForwardingDelivery(ctx, h)
	publisher, err := connection.paths.finishOpen(stream, err)
	if err != nil {
		code := tunnelv1.Unavailable
		var rejected *tunnel.ProtocolError
		var cleanup *tunnel.SessionCleanupError
		if ctx.Err() == nil && errors.As(err, &rejected) && rejected.Code == tunnelv1.ServicePeerUnsupported &&
			!errors.As(err, &cleanup) && failure.Only(err, rejected) {
			code = tunnelv1.ServicePeerUnsupported
		}
		return errors.Join(incoming.Reject(code), err)
	}
	defer func() { result = errors.Join(result, publisher.Close()) }()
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
		for range rc.visitors {
			a.releaseStream()
			connection.peerReserved.Add(-1)
		}
		clear(rc.visitors)
		rc.mu.Unlock()
		a.peerMu.Lock()
		delete(a.peerOwners, rc)
		a.peerMu.Unlock()
	}
	if err := incoming.AcceptPeer(); err != nil {
		return err
	}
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
			result = errors.Join(result, interruptErr)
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
	if a.observer != nil {
		a.observer.ObserveRelayTransfer(copied.LeftToRight, copied.RightToLeft, err)
	}
	if cause := context.Cause(life); cause != nil && (muxsession.NormalSessionCloseOnly(err) || failure.Only(err, cause)) {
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
		case tunnelv1.ServicePeerReserveBatch:
			// publish the new reservations together. a rejected batch returns
			// only its pending slots, leaving earlier visitor charges intact.
			added := make([]string, 0, len(h.Peer.VisitorConnectionIDs))
			for _, id := range h.Peer.VisitorConnectionIDs {
				if _, exists := rc.visitors[id]; exists {
					continue
				}
				if !a.acquireStream() {
					for range added {
						a.releaseStream()
					}
					code = tunnelv1.CapacityExceeded
					break
				}
				added = append(added, id)
			}
			if code == "" {
				for _, id := range added {
					rc.visitors[id] = struct{}{}
				}
				rc.connection.peerReserved.Add(int64(len(added)))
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
