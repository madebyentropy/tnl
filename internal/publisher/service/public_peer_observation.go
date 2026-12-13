package service

import (
	"context"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// publicPeerObservations is embedded by the public owner. it borrows installed
// carriers and sessions, and never starts or closes their work.
type publicPeerObservations struct {
	mu                       sync.Mutex
	peerID, serviceID, runID string
	carriers                 peerPathCarriers
	remote                   remotePathObservation
}

func (p *publicPeer) networkPath(ctx context.Context, h tunnelv1.ServiceForwardingHeader) observability.NetworkPath {
	unknown := observability.NetworkPath{Version: 2, AccessPath: "public", ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID,
		VisitorConnectionID: h.VisitorConnectionID, TraceParent: h.TraceContext.TraceParent,
		IngressID: p.ingress.IngressID, IngressRunID: p.ingress.IngressRunID}
	if h.NetworkPath != nil {
		unknown.IngressRegion = h.NetworkPath.IngressRegion
	}
	current := func() bool {
		return ctx.Err() == nil && p.bound.currentAdmission(tunnel.ServiceForwardingRef(h), h)
	}
	if !current() {
		return unknown
	}
	p.mu.Lock()
	session, packets := p.session, p.packets
	p.mu.Unlock()
	if session == nil || packets == nil || session.Err() != nil {
		return unknown
	}
	selected, available := packets.ObserveDelivery()
	snapshot := p.observations.snapshot(h, selected, available, session.RTT)
	if !current() || session.Err() != nil {
		return unknown
	}
	return snapshot
}

// install follows successful physical installation while the caller still owns
// that slot's installation gate. claimed is the exact authenticated outer session.
// absent optional diagnostics never invent transport or relay facts.
func (p *publicPeerObservations) install(claimed *Claimed, h tunnelv1.ServiceForwardingHeader, slot *peer.CarrierSlot) {
	if claimed == nil || claimed.session == nil || slot == nil || h.Peer == nil || h.ConnectionSlot > 1 ||
		claimed.ref != tunnel.ServiceForwardingRef(h) {
		return
	}
	revision := slot.Generation()
	r := tunnelv1.NetworkPathRelay{Connection: tunnel.ServiceForwardingRef(h), RelayID: h.RelayID, RelayRunID: h.RelayRunID,
		RelayLeaseRevision: h.RelayLeaseRevision, CarrierRevision: h.Peer.Revision}
	if h.NetworkPath != nil {
		r.Region = h.NetworkPath.RelayRegion
		r.Hop = tunnelv1.NetworkPathHop{Transport: h.NetworkPath.IngressRelayTransport,
			RTTMillis: h.NetworkPath.IngressRelayRTTMillis, ObservedAt: h.NetworkPath.IngressRelayRTTObservedAt}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.peerID, p.serviceID, p.runID = h.Peer.PeerID, h.ServiceID, h.ServiceRunID
	p.carriers[h.ConnectionSlot] = peerPathCarrier{relay: r,
		observation: peer.DeliveryObservation{Carrier: revision},
		source:      claimed.pathSource(),
		current: func() bool {
			return slot.Current(revision) && claimed.session.Err() == nil && claimed.bound.current(claimed.ref)
		}}
}

func (p *publicPeerObservations) observe(o tunnelv1.NetworkPathObservation) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if o.Validate() != nil || o.AccessPath != "public" || o.PeerID != p.peerID || o.ServiceID != p.serviceID || o.ServiceRunID != p.runID ||
		o.BindingGeneration != peer.ServiceBinding(p.peerID).Generation || o.OperationID != "" || o.BindingChallenge != "" {
		return
	}
	for _, r := range o.Relays {
		if !p.relayMatchesLocked(r) {
			return
		}
	}
	p.remote.store(o, time.Now())
}

func (p *publicPeerObservations) relayMatchesLocked(r tunnelv1.NetworkPathRelay) bool {
	c := p.carriers[r.Connection.ConnectionSlot]
	return c.current != nil && c.current() && c.relay.Connection == r.Connection &&
		c.relay.RelayID == r.RelayID && c.relay.RelayRunID == r.RelayRunID &&
		c.relay.RelayLeaseRevision == r.RelayLeaseRevision && c.relay.CarrierRevision == r.CarrierRevision
}

// snapshot is called without publicPeer.mu or Bound.mu. the caller checks its
// own lifetime and samples Endpoint before entering this helper.
func (p *publicPeerObservations) snapshot(h tunnelv1.ServiceForwardingHeader, selected peer.DeliveryObservation, available bool, rtt func() muxsession.RTTSample) observability.NetworkPath {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := observability.NetworkPath{Version: 2, AccessPath: "public", ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID,
		VisitorConnectionID: h.VisitorConnectionID, TraceParent: h.TraceContext.TraceParent}
	if h.PublicService != nil {
		path.IngressID, path.IngressRunID = h.PublicService.IngressID, h.PublicService.IngressRunID
	}
	if h.NetworkPath != nil {
		path.IngressRegion = h.NetworkPath.IngressRegion
	}
	sample := p.carriers.sample(p.remote.value, p.relayMatchesLocked, selected, available, peer.ServiceBinding(p.peerID), rtt)
	return observability.ProjectNetworkPath(path, sample, time.Now())
}
