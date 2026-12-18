package relay

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"go.opentelemetry.io/otel/trace"
)

type servicePeerCarrierKey struct {
	session *tunnel.Session
	peer    string
	slot    uint8
}

// once the publisher ends its lifetime reply, no further request bytes are
// expected. allow the ingress FIN to follow, but a vanished ingress must not
// hold the publisher's drain open until the management connection times out.
type peerLifetimeStream struct{ muxsession.Stream }

func (s peerLifetimeStream) CloseWrite() error {
	if err := s.Stream.CloseWrite(); err != nil {
		return err
	}
	return s.SetReadDeadline(time.Now().Add(time.Second))
}

// reservations belong to this exact ingress transport, peer, and carrier
// revision. replacing the bridge cannot inherit any of its capacity.
type servicePeerCarrier struct {
	header     tunnelv1.ServiceForwardingHeader
	grant      ingressPacketGrant
	connection *serviceConnection
	cancel     context.CancelFunc
	mu         sync.Mutex
	visitors   map[string]struct{}
	changed    chan struct{}
	closed     bool
	revision   uint64
}

func newServicePeerCarrier(life context.Context, cancel context.CancelFunc, h tunnelv1.ServiceForwardingHeader, authority packetAuthority, now func() time.Time) *servicePeerCarrier {
	rc := &servicePeerCarrier{header: h, connection: authority.connection, cancel: cancel,
		visitors: make(map[string]struct{}), changed: make(chan struct{}), revision: h.Peer.Revision}
	rc.grant.authority, rc.grant.life, rc.grant.now = authority, life, now
	rc.grant.publish(h)
	return rc
}

func (a *ForwardingAcceptor) forwardPeerCarrier(ctx context.Context, incoming *tunnel.IncomingServiceForwardingStream, ingress *peer.SharedSession) (result error) {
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
	opening := a.snapshot()
	lease := opening.Lease()
	connection, ok := a.registry.candidate(h, lease, a.now())
	if !ok {
		return reject(tunnelv1.StaleConnectionAssignment)
	}
	authority := connection.packetAuthority(a.snapshot, opening)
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
	rc := newServicePeerCarrier(life, cancel, h, authority, a.now)
	a.peerMu.Lock()
	if a.peers == nil {
		a.peers = make(map[servicePeerCarrierKey]*servicePeerCarrier)
	}
	old := a.peers[key]
	if old != nil && old.revision >= h.Peer.Revision || !rc.permitsOpening() {
		a.peerMu.Unlock()
		cancel()
		return reject(tunnelv1.StaleConnectionAssignment)
	}
	if old != nil {
		old.cancel()
	}
	a.peers[key] = rc
	if a.peerOwners == nil {
		a.peerOwners = make(map[*servicePeerCarrier]struct{})
	}
	a.peerOwners[rc] = struct{}{}
	a.peerMu.Unlock()
	// physical stream closure and watcher joins precede capacity return.
	release = func() {
		cancel()
		a.peerMu.Lock()
		if a.peers[key] == rc {
			delete(a.peers, key)
		}
		a.peerMu.Unlock()
		rc.mu.Lock()
		rc.grant.until.Store(nil)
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
	slot := peer.NewCarrierSlot()
	var bridge *peer.ForwardingRegistration
	closePackets := sync.OnceFunc(func() {
		if bridge != nil {
			diagnostic.cleanup = errors.Join(diagnostic.cleanup, bridge.Close())
		}
		diagnostic.cleanup = errors.Join(diagnostic.cleanup, slot.Close())
	})
	defer closePackets()
	binding, err := peer.ServiceDelivery(h, 1, func(tunnelv1.PeerPacket) bool { return rc.permitsPackets() })
	if err != nil {
		return reject(tunnelv1.InvalidMessage)
	}
	var sent, returned atomic.Int64
	var upload, download func(int64)
	if a.observer != nil {
		upload, download = a.observer.RelayByteObservers()
	}
	binding.ObservePacket = peerTransfers(&returned, download)
	leg, err := ingress.Register(binding, false)
	if err != nil {
		return reject(tunnelv1.Unavailable)
	}
	if err := slot.Install(leg); err != nil {
		return errors.Join(reject(tunnelv1.Unavailable), err)
	}
	binding.Role = 0
	binding.ObservePacket = peerTransfers(&sent, upload)
	bridge, err = connection.packets.RegisterForwarding(binding, true, slot)
	if err != nil {
		return reject(tunnelv1.Unavailable)
	}
	if !rc.permitsOpening() {
		return reject(tunnelv1.StaleConnectionAssignment)
	}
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
			if !rc.permitsPackets() {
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
	// only the signed bootstrap and its lifetime use the reliable stream.
	// either packet direction failing retires this exact carrier, including
	// when the WSS introduction or an entered write is still blocked.
	run, stopPackets := context.WithCancel(life)
	var workers sync.WaitGroup
	var packetErr [2]error
	for i, forward := range []func(context.Context) error{bridge.ForwardToPublisher, bridge.ForwardToConnector} {
		workers.Go(func() {
			failed := forward(run)
			// a WSS frame-boundary FIN can race the lifetime stream's
			// ReturnEnded. allow the copy to finish, but never accept a
			// truncated frame or leave an orphaned registration running.
			if failed == io.EOF {
				timer := time.NewTimer(time.Second)
				defer timer.Stop()
				select {
				case <-run.Done():
					return
				case <-timer.C:
				}
			}
			// cancellation reaches sibling session and worker contexts in
			// either order. classify each result before joining the causes.
			if (run.Err() == nil && ctx.Err() == nil) || !(muxsession.NormalSessionCloseOnly(failed) || failure.Only(failed, context.Canceled)) {
				packetErr[i] = failed
			}
			if run.Err() == nil {
				cancel()
			}
		})
	}
	err = diagnostic.copyStreams(life, peerLifetimeStream{incoming.Stream()}, publisher, "peer_connection_stopped", a.observer)
	stopPackets()
	workers.Wait()
	closePackets()
	diagnostic.sent += sent.Load()
	diagnostic.returned += returned.Load()
	if cause := context.Cause(life); cause != nil && (muxsession.NormalSessionCloseOnly(err) || failure.Only(err, cause)) {
		err = nil
	}
	err = errors.Join(err, packetErr[0], packetErr[1])
	finishForward(err)
	if a.observer != nil {
		a.observer.ObserveRelayPeerTransfer(diagnostic.sent, diagnostic.returned, err)
	}
	return err
}

// charge a forwarded frame once, on its destination leg. bootstrap bytes
// continue to use the stream copy's independent progress and final totals.
func peerTransfers(total *atomic.Int64, progress func(int64)) peer.PacketObserver {
	return func(event peer.PacketEvent) {
		if event.Stage != peer.Submitted {
			return
		}
		n := int64(event.Bytes + tunnelv1.PeerPacketOverhead)
		total.Add(n)
		if progress != nil {
			progress(n)
		}
	}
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
	established := h.Peer.Mode == tunnelv1.ServicePeerRenew || h.Peer.Mode == tunnelv1.ServicePeerRelease
	if rc.closed || rc.revision != h.Peer.Revision ||
		rc.header.PublicService.IngressID != h.PublicService.IngressID || rc.header.PublicService.IngressRunID != h.PublicService.IngressRunID ||
		rc.header.PublicService.IngressLeaseRevision != h.PublicService.IngressLeaseRevision ||
		!rc.commandAllowedLocked(a, h, established) {
		return tunnelv1.StaleConnectionAssignment
	}
	switch h.Peer.Mode {
	case tunnelv1.ServicePeerRenew:
		// the new routing observation replaces only its own absolute fence.
		// it does not copy a visitor's deadline into the shared bridge.
		rc.header = h
		rc.grant.publish(h)
		close(rc.changed)
		rc.changed = make(chan struct{})
	case tunnelv1.ServicePeerReserve:
		if !rc.reserveVisitorsLocked(a, []string{h.VisitorConnectionID}) {
			return tunnelv1.CapacityExceeded
		}
	case tunnelv1.ServicePeerReserveBatch:
		if !rc.reserveVisitorsLocked(a, h.Peer.VisitorConnectionIDs) {
			return tunnelv1.CapacityExceeded
		}
	case tunnelv1.ServicePeerRelease:
		rc.releaseVisitorLocked(a, h.VisitorConnectionID)
	default:
		return tunnelv1.InvalidMessage
	}
	return ""
}

func (rc *servicePeerCarrier) commandAllowedLocked(a *ForwardingAcceptor, h tunnelv1.ServiceForwardingHeader, established bool) bool {
	// validate the command against the opening assignment. after the
	// registry wait, sample the current lease again: an uninterrupted
	// renewal may change the deadline while leaving that assignment live.
	current, valid := a.registry.findCandidate(h, a.currentLease(), a.now(), established)
	if !valid || current != rc.connection {
		return false
	}
	for range 2 {
		snapshot := rc.grant.authority.live()
		if snapshot == nil {
			return false
		}
		now := a.now()
		allowed := rc.header.ExpiresAt.After(now) && rc.header.ServingUntil.After(now) &&
			h.ExpiresAt.After(now) && h.ServingUntil.After(now) && leasePermits(&snapshot.lease, now, established) &&
			rc.grant.life.Err() == nil && (established || !a.registry.draining.Load())
		if rc.grant.authority.current(snapshot) {
			return allowed
		}
	}
	return false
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
