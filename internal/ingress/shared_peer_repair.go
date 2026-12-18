package ingress

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// the gate owns repair slots, carrier revisions, and installed carrier metadata.
// a canceled attempt keeps its slot until its physical cleanup has joined.
type ingressPeerRepair struct {
	state  ServicePeerState
	relay  ingressv1.ServiceRelay
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

type carrierRenewal struct {
	carrier *ingressPeerCarrier
	relay   ingressv1.ServiceRelay
	header  tunnelv1.ServiceForwardingHeader
}

// only the opening's explicit pre-bootstrap capability rejection can produce
// this result. joining attempts must never turn a later admission failure into
// permission to fall back to ordinary forwarding.
type unsupportedPeerCarrierError struct{ err error }

func (e *unsupportedPeerCarrierError) Error() string { return e.err.Error() }
func (e *unsupportedPeerCarrierError) Unwrap() error { return e.err }

type peerCarrierRejection struct {
	reason string
	cause  error
}

func (e *peerCarrierRejection) Error() string { return "ingress: peer carrier rejected: " + e.reason }
func (e *peerCarrierRejection) Unwrap() error { return e.cause }

// PeerCarrierRejection returns only the fixed category recorded by the carrier
// fence. underlying error text, authority proofs, and endpoint facts stay private.
func PeerCarrierRejection(err error) string {
	var rejection *peerCarrierRejection
	if errors.As(err, &rejection) {
		return rejection.reason
	}
	return ""
}

func peerRepairUntil(state ServicePeerState, relay ingressv1.ServiceRelay) time.Time {
	// Until already spends the signed authority in the ingress clock.
	return privateMinTime(state.Until, relay.ServingUntil)
}

func samePeerRelay(a, b ingressv1.ServiceRelay) bool {
	return a.ConnectionSlot == b.ConnectionSlot && a.PublisherConnectionId == b.PublisherConnectionId &&
		a.ConnectionAssignmentRevision == b.ConnectionAssignmentRevision && a.RelayServiceId == b.RelayServiceId &&
		a.RelayId == b.RelayId && a.RelayRunId == b.RelayRunId && a.RelayLeaseRevision == b.RelayLeaseRevision &&
		a.InternalRelayAddress == b.InternalRelayAddress && a.TlsServerName == b.TlsServerName
}

func (r *ingressPeerRepair) current(state ServicePeerState, relay ingressv1.ServiceRelay) bool {
	return samePeerRelay(r.relay, relay) && r.state.ServiceID == state.ServiceID && r.state.RunID == state.RunID &&
		r.state.RunNumber == state.RunNumber && r.state.Hostname == state.Hostname && r.state.Ingress == state.Ingress &&
		r.state.Authority.EndpointRevision == state.Authority.EndpointRevision &&
		r.state.Authority.VisitorPolicyRevision == state.Authority.VisitorPolicyRevision &&
		!state.Until.Before(r.state.Until) && !relay.ServingUntil.Before(r.relay.ServingUntil) &&
		state.Authority.ValidUntil >= r.state.Authority.ValidUntil
}

func (p *ingressPeer) peerGate(ctx context.Context) error {
	select {
	case p.gate <- struct{}{}:
		if err := errors.Join(context.Cause(ctx), context.Cause(p.ctx)); err != nil {
			<-p.gate
			return err
		}
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-p.ctx.Done():
		return context.Cause(p.ctx)
	}
}

func (p *ingressPeer) refreshCarriers(state ServicePeerState) error {
	if err := p.peerGate(p.ctx); err != nil {
		return err
	}
	var available [2]*ingressv1.ServiceRelay
	for _, relay := range state.Relays {
		available[relay.ConnectionSlot] = &relay
	}
	var renewals []carrierRenewal
	for slot := range 2 {
		relay := available[slot]
		if pending := p.repairs[slot]; pending != nil {
			if relay == nil || !pending.current(state, *relay) {
				pending.cancel()
			}
			select {
			case <-pending.done:
				p.repairs[slot] = nil
			default:
			}
		}
		current := p.carriers[slot]
		// a newly installed path has not had a probe round trip yet. spend the
		// endpoint's probe timeout before treating absent evidence as failure.
		if current != nil && (relay != nil && !samePeerRelay(current.relay, *relay) ||
			!current.header.ExpiresAt.After(time.Now()) || !current.header.ServingUntil.After(time.Now()) ||
			!current.probeUntil.After(time.Now()) && !p.packets.PathHealthy(slot)) {
			p.removeCarrierLocked(slot)
			current = nil
		}
		if relay == nil {
			continue
		}
		if current != nil {
			renewals = append(renewals, carrierRenewal{current, *relay, p.header(state, *relay, tunnelv1.ServicePeerRenew, current.header.Peer.Revision, "")})
			continue
		}
		if p.repairs[slot] != nil || !peerRepairUntil(state, *relay).After(time.Now()) {
			continue
		}
		call, cancel := context.WithDeadline(p.ctx, peerRepairUntil(state, *relay))
		pending := &ingressPeerRepair{state: state, relay: *relay, ctx: call, cancel: cancel, done: make(chan struct{})}
		p.repairs[slot] = pending
		draining := p.draining[slot]
		p.workers.Go(func() {
			defer close(pending.done)
			defer pending.cancel()
			// spend the original repair deadline on this slot's predecessor.
			// never wait for its physical close under the visitor gate.
			if draining != nil {
				select {
				case <-draining:
				case <-pending.ctx.Done():
					return
				}
			}
			// a failed attempt stays absent. the next routing observation may
			// retry it; normal availability failures do not end survivor traffic.
			_ = p.openCarrier(pending.ctx, pending.state, pending.relay, pending)
		})
	}
	<-p.gate
	return p.renewCarriers(renewals)
}

// renew both installed carriers independently. only a confirmed survivor
// starts the shorter wait for its sibling. if neither answers, retain the
// established delivery and its original expiry, even while routing is stale.
func (p *ingressPeer) renewCarriers(renewals []carrierRenewal) error {
	if len(renewals) == 0 {
		return nil
	}
	call, cancel := context.WithTimeout(p.ctx, 2*time.Second)
	defer cancel()
	type result struct {
		renewal carrierRenewal
		err     error
	}
	results := make(chan result, len(renewals))
	for _, renewal := range renewals {
		go func() {
			err := p.command(call, renewal.header, renewal.relay)
			p.recordRepairCleanup(err)
			results <- result{renewal, err}
		}()
	}
	first := <-results
	var second result
	var stalled bool
	if len(renewals) == 2 {
		if first.err == nil {
			timer := time.NewTimer(alternateAttemptTimeout)
			select {
			case second = <-results:
				timer.Stop()
			case <-timer.C:
				cancel()
				second = <-results
				stalled = errors.Is(second.err, context.Canceled)
			}
		} else {
			second = <-results
		}
	}
	if err := p.peerGate(p.ctx); err != nil {
		return err
	}
	defer func() { <-p.gate }()
	for _, r := range []result{first, second} {
		if next := r.renewal; next.carrier != nil && r.err == nil && p.carriers[next.relay.ConnectionSlot] == next.carrier {
			next.carrier.renew(next.header)
			next.carrier.relay = next.relay
		}
	}
	if stalled {
		survivor, silent := first.renewal, second.renewal
		if p.carriers[survivor.relay.ConnectionSlot] == survivor.carrier && survivor.carrier.life.Err() == nil &&
			privateMinTime(survivor.header.ExpiresAt, survivor.header.ServingUntil).After(time.Now()) &&
			p.carriers[silent.relay.ConnectionSlot] == silent.carrier {
			p.removeCarrierLocked(silent.relay.ConnectionSlot)
		}
	}
	return nil
}

func (p *ingressPeer) openCarrier(ctx context.Context, state ServicePeerState, relay ingressv1.ServiceRelay, repair *ingressPeerRepair) (result error) {
	ctx, cancel := context.WithDeadline(ctx, peerRepairUntil(state, relay))
	defer cancel()
	defer func() { p.recordRepairCleanup(result) }()
	if err := p.peerGate(ctx); err != nil {
		return err
	}
	slot := relay.ConnectionSlot
	if p.carriers[slot] != nil || repair != nil && p.repairs[slot] != repair {
		<-p.gate
		return ErrServiceAdmission
	}
	p.revisions[slot]++
	h := p.header(state, relay, tunnelv1.ServicePeerCarrier, p.revisions[slot], "")
	h.Peer.DeliveryKey = make([]byte, 32)
	rand.Read(h.Peer.DeliveryKey)
	// bootstrap cannot outlive this attempt. offer only that bounded lifetime,
	// not the unused tail of the routing and relay grants. refreshed local clock
	// estimates must still cover the whole offer at every activation fence.
	until, _ := ctx.Deadline()
	h.ExpiresAt = privateMinTime(h.ExpiresAt, until)
	h.ServingUntil = privateMinTime(h.ServingUntil, until)
	<-p.gate
	outer, err := p.owner.openServiceRelay(ctx, relay, h, nil)
	if err != nil {
		if ctx.Err() == nil && tunnel.ServicePeerUnsupportedOnly(err) {
			return &unsupportedPeerCarrierError{err}
		}
		return err
	}
	// a rejected candidate has the same retirement semantics as an installed
	// carrier: retain its operation failure, but do not invent failed physical
	// cleanup from the relay's earlier reset. independent close failures remain.
	closeOuter := sync.OnceValue(func() error { return peer.CloseCarrier(&peer.StreamCarrier{Conn: outer}) })
	interrupted := make(chan struct{})
	var interruptErr error
	stop := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		interruptErr = closeOuter()
	})
	join := sync.OnceValue(func() error {
		if !stop() {
			<-interrupted
		}
		return interruptErr
	})
	retire := closeOuter
	defer func() {
		cleanup := join()
		if retire != nil {
			cleanup = errors.Join(cleanup, retire())
		}
		if cleanup != nil {
			result = errors.Join(result, &tunnel.SessionCleanupError{Err: cleanup})
		}
	}()
	trust := p.owner.peerTLS.Clone()
	trust.ServerName = state.Hostname
	// reservations and renewals name the revision, never its packet key.
	management, offer := h, *h.Peer
	offer.DeliveryKey = nil
	management.Peer = &offer
	var installed tunnelv1.ServicePeerInstalled
	var unlock func()
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	connection, err := peer.BootstrapCarrier(ctx, outer, trust, false, func(exchange io.ReadWriter) error {
		bootstrap, err := visitortoken.SignServicePeer(state.Key, h, p.secret)
		if err != nil {
			return err
		}
		if err := tunnelv1.WriteServicePeerBootstrap(exchange, bootstrap); err != nil {
			return err
		}
		installed, err = tunnelv1.ReadServicePeerInstalled(exchange)
		if err != nil {
			return err
		}
		// a failed reservation leaves the publisher waiting for activation.
		// send FIN and let it end the accepted reply, even on this path.
		retire = func() error {
			if ctx.Err() != nil {
				return closeOuter()
			}
			return peer.RetireServiceLifetime(outer)
		}
		if installed.Code != "" {
			return &tunnel.ProtocolError{Code: installed.Code}
		}
		unlock, err = p.restoreCarrierReservations(ctx, management, relay, repair)
		if err != nil {
			return err
		}
		// only activation holds the admission gate across a network exchange.
		// restoration uses its full authority deadline; this final exchange has
		// one ordinary relay-attempt budget so a stalled peer cannot hold it.
		activation, stopActivation := context.WithTimeout(ctx, 2*time.Second)
		defer stopActivation()
		until, _ := activation.Deadline()
		if err := outer.SetDeadline(until); err != nil {
			return err
		}
		if err := tunnelv1.WriteServicePeerActivation(exchange, tunnelv1.ServicePeerActivation{PeerID: p.id, Revision: h.Peer.Revision}); err != nil {
			return err
		}
		frame, err := tunnelv1.ReadReturnFrame(exchange)
		if err == nil && frame.Kind != tunnelv1.ReturnAccepted {
			return ErrServiceAdmission
		}
		return err
	})
	if err != nil {
		return err
	}
	if err := errors.Join(join(), context.Cause(ctx)); err != nil {
		return err
	}
	// activation succeeded at the publisher. even if the final routing
	// check fails, let the relay finish its reply before canceling reads.
	retire = func() error { return peer.RetireServiceLifetime(connection) }
	if err := p.carrierRepairFence(h, repair); err != nil {
		return err
	}
	current := &ingressPeerCarrier{relay: relay, until: new(atomic.Pointer[time.Time])}
	current.renew(management)
	carrier, err := outer.packets.RegisterService(h, 0, p.owner.peerConnectivity.ObservePacket, current.admit)
	if err != nil {
		return err
	}
	retire = nil
	if err := p.paths[slot].Install(peer.BindServiceLifetime(carrier, connection)); err != nil {
		return &tunnel.SessionCleanupError{Err: err}
	}
	life, installedPath := p.paths[slot].InstalledContext()
	if !installedPath {
		return ErrServiceAdmission
	}
	current.life, current.probeUntil = life, time.Now().Add(p.packets.PathTimeout())
	p.carriers[slot] = current
	p.observations.install(h, p.paths[slot], outer)
	p.mu.Lock()
	if p.authority.Peer == nil || h.ExpiresAt.After(p.authority.ExpiresAt) {
		p.authority = management
	}
	p.mu.Unlock()
	unlock()
	unlock = nil
	// only sequential initial setup creates the peer session. repair workers
	// begin after ready and never replace these run-owned objects.
	if repair == nil && p.transport == nil {
		p.streams = min(installed.Streams, p.owner.peerVisitorCapacity)
		p.direct = installed.Direct
		config, err := peer.ServiceSessionConfig(p.streams, true)
		if err != nil {
			return err
		}
		p.transport = peer.NewSocketSessionTransport(p.packets, p.owner.peerSocket)
		p.session, p.connection, err = p.transport.Dial(ctx, trust, config)
		if err != nil {
			return err
		}
	}
	return nil
}

// the caller holds the gate. authority is checked again after bootstrap and
// immediately before local packet installation, even if a peer replied late.
func (p *ingressPeer) carrierRepairFence(h tunnelv1.ServiceForwardingHeader, repair *ingressPeerRepair) error {
	// PeerState reads the routing owner's local snapshot, independently of the
	// serve loop that may be waiting for this gate. an unavailable snapshot may
	// wait for publication, so retain the attempt budget and every old deadline.
	parent := p.ctx
	if repair != nil {
		parent = repair.ctx
	}
	until := privateMinTime(time.Now().Add(2*time.Second), privateMinTime(h.ExpiresAt, h.ServingUntil))
	call, cancel := context.WithDeadline(parent, until)
	defer cancel()
	state, err := p.owner.peerState(call, h.ServiceRunID, h.PublicService.IngressRunID)
	if err != nil {
		return &peerCarrierRejection{"routing_lookup", errors.Join(ErrServiceAdmission, err)}
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed || p.ctx.Err() != nil || call.Err() != nil || !h.ExpiresAt.After(time.Now()) || !h.ServingUntil.After(time.Now()) ||
		p.revisions[h.ConnectionSlot] != h.Peer.Revision ||
		p.carriers[h.ConnectionSlot] != nil || repair != nil && (p.repairs[h.ConnectionSlot] != repair || repair.ctx.Err() != nil) {
		return &peerCarrierRejection{"lifetime_or_revision_changed", ErrServiceAdmission}
	}
	if state.ServiceID != h.ServiceID || state.RunID != h.ServiceRunID || state.RunNumber != h.RunNumber ||
		state.Hostname != h.Peer.ServerName || state.Ingress != *h.PublicService {
		return &peerCarrierRejection{"run_or_ingress_changed", ErrServiceAdmission}
	}
	if state.Authority.EndpointRevision != h.Peer.Authority.EndpointRevision ||
		state.Authority.VisitorPolicyRevision != h.Peer.Authority.VisitorPolicyRevision {
		return &peerCarrierRejection{"endpoint_or_policy_changed", ErrServiceAdmission}
	}
	if state.Authority.ValidUntil < h.Peer.Authority.ValidUntil {
		return &peerCarrierRejection{"authority_lifetime_shortened", ErrServiceAdmission}
	}
	if state.Until.Before(h.ExpiresAt) {
		return &peerCarrierRejection{"routing_lifetime_shortened", ErrServiceAdmission}
	}
	for _, relay := range state.Relays {
		if relay.ConnectionSlot == int(h.ConnectionSlot) && relay.PublisherConnectionId == h.PublisherConnectionID &&
			uint64(relay.ConnectionAssignmentRevision) == h.ConnectionAssignmentRevision &&
			relay.RelayServiceId == h.RelayServiceID && relay.RelayId == h.RelayID && relay.RelayRunId == h.RelayRunID &&
			uint64(relay.RelayLeaseRevision) == h.RelayLeaseRevision && !relay.ServingUntil.Before(h.ServingUntil) &&
			(repair == nil || repair.current(state, relay)) {
			return nil
		}
	}
	return &peerCarrierRejection{"connected_relay_changed_or_expired", ErrServiceAdmission}
}

func (p *ingressPeer) livePeerVisitors() map[string]struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	live := make(map[string]struct{}, len(p.visitors))
	for id, visitor := range p.visitors {
		if !visitor.closing && visitor.ctx.Err() == nil {
			live[id] = struct{}{}
		}
	}
	return live
}

// the returned unlock holds the final admission boundary through activation and
// installation. all reservation and release I/O happens before acquiring it.
func (p *ingressPeer) restoreCarrierReservations(ctx context.Context, h tunnelv1.ServiceForwardingHeader, relay ingressv1.ServiceRelay, repair *ingressPeerRepair) (func(), error) {
	charged := make(map[string]struct{})
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		live := p.livePeerVisitors()
		for id := range charged {
			if _, exists := live[id]; exists {
				continue
			}
			release, offer := h, *h.Peer
			offer.Mode = tunnelv1.ServicePeerRelease
			release.Peer, release.VisitorConnectionID = &offer, id
			if err := p.command(ctx, release, relay); err != nil {
				return nil, err
			}
			delete(charged, id)
		}
		var missing []string
		for id := range live {
			if _, exists := charged[id]; !exists {
				missing = append(missing, id)
			}
		}
		slices.Sort(missing)
		for len(missing) != 0 {
			batch, count, err := peerReservationBatch(ctx, h, missing)
			if err != nil {
				return nil, err
			}
			if err := p.command(ctx, batch, relay); err != nil {
				return nil, err
			}
			for _, id := range missing[:count] {
				charged[id] = struct{}{}
			}
			missing = missing[count:]
		}
		if err := p.peerGate(ctx); err != nil {
			return nil, err
		}
		if err := p.carrierRepairFence(h, repair); err != nil {
			<-p.gate
			return nil, err
		}
		live = p.livePeerVisitors()
		same := len(live) == len(charged)
		for id := range live {
			if _, exists := charged[id]; !exists {
				same = false
				break
			}
		}
		if same {
			return func() { <-p.gate }, nil
		}
		<-p.gate
	}
}

func peerReservationBatch(ctx context.Context, header tunnelv1.ServiceForwardingHeader, ids []string) (tunnelv1.ServiceForwardingHeader, int, error) {
	offer := *header.Peer
	offer.Mode = tunnelv1.ServicePeerReserveBatch
	header.Peer, header.VisitorConnectionID = &offer, ""
	header.TraceContext = observability.WireTrace(ctx)
	for count := min(len(ids), tunnelv1.MaxServicePeerReserveBatchIDs); ; count = max(1, count/2) {
		offer.VisitorConnectionIDs = ids[:count]
		err := tunnelv1.WriteServiceForwardingHeader(io.Discard, header)
		if err == nil {
			return header, count, nil
		}
		if count <= 1 {
			return tunnelv1.ServiceForwardingHeader{}, 0, err
		}
	}
}

func (p *ingressPeer) recordRepairCleanup(err error) {
	p.cleanup.Record(p.ctx, peerCommandCleanup(err))
}

func peerCommandCleanup(err error) error {
	if cleanup, ok := err.(*tunnel.SessionCleanupError); ok {
		return cleanup.Err
	}
	var result error
	switch err := err.(type) {
	case interface{ Unwrap() []error }:
		for _, cause := range err.Unwrap() {
			result = errors.Join(result, peerCommandCleanup(cause))
		}
	case interface{ Unwrap() error }:
		result = peerCommandCleanup(err.Unwrap())
	}
	return result
}
