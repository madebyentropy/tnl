package service

import (
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func (p *PeerSession) pathBindingMatchesLocked(o tunnelv1.NetworkPathObservation) bool {
	b := p.network
	return o.AccessPath == "connector" && o.PeerID == p.identity.pairID &&
		o.ServiceID == p.identity.serviceID && o.ServiceRunID == p.identity.runID &&
		o.BindingGeneration == b.generation && o.OperationID == b.operation && o.BindingChallenge == b.challenge
}

func (p *PeerSession) pathRelayMatchesLocked(r tunnelv1.NetworkPathRelay) bool {
	slot := r.Connection.ConnectionSlot
	if slot > 1 {
		return false
	}
	want, claimed := p.network.relays[slot], p.deliverySlots[slot]
	return claimed != nil && claimed.ref == r.Connection && p.bound.packetSlots[slot] == claimed &&
		p.packetPaths[slot] != nil && p.packetPaths[slot].Current(p.pathCarriers[slot].Carrier) &&
		want.PublisherConnectionId == r.Connection.PublisherConnectionID && uint64(want.AssignmentRevision) == r.Connection.ConnectionAssignmentRevision &&
		want.RelayLease.RelayServiceId == r.Connection.RelayServiceID && want.RelayLease.RelayId == r.RelayID &&
		want.RelayLease.RelayRunId == r.RelayRunID && uint64(want.RelayLease.RelayLeaseRevision) == r.RelayLeaseRevision
}

func (p *PeerSession) observeConnectorPath(o tunnelv1.NetworkPathObservation) {
	if o.Validate() != nil {
		return
	}
	p.bound.mu.Lock()
	defer p.bound.mu.Unlock()
	if !p.deliveryCurrentLocked() || !p.pathBindingMatchesLocked(o) {
		return
	}
	for _, relay := range o.Relays {
		if !p.pathRelayMatchesLocked(relay) {
			return
		}
	}
	p.pathRemote.store(o, time.Now())
}

func (p *PeerSession) connectorNetworkPath(visitor, trace string) observability.NetworkPath {
	// endpoint observation can check direct consent; never enter it under Bound.mu.
	p.bound.mu.Lock()
	packets := p.packets
	p.bound.mu.Unlock()
	var selected peer.DeliveryObservation
	var available bool
	if packets != nil {
		selected, available = packets.ObserveDelivery()
	}
	p.bound.mu.Lock()
	defer p.bound.mu.Unlock()
	path := observability.NetworkPath{Version: 2, AccessPath: "connector", ServiceID: p.identity.serviceID,
		ServiceRunID: p.identity.runID, VisitorConnectionID: visitor, TraceParent: trace}
	if !p.deliveryCurrentLocked() {
		return path
	}
	remote := p.pathRemote.value
	if !p.pathBindingMatchesLocked(remote) {
		remote = tunnelv1.NetworkPathObservation{}
	}
	var carriers peerPathCarriers
	for slot, c := range p.deliverySlots {
		if c == nil {
			continue
		}
		// connector pair contracts do not authenticate a relay region.
		lease := p.network.relays[slot].RelayLease
		relay := tunnelv1.NetworkPathRelay{Connection: c.ref, RelayID: lease.RelayId,
			RelayRunID: lease.RelayRunId, RelayLeaseRevision: uint64(lease.RelayLeaseRevision)}
		carriers[slot] = peerPathCarrier{relay: relay, observation: p.pathCarriers[slot], source: c.pathSource(),
			current: func() bool { return p.pathRelayMatchesLocked(relay) }}
	}
	sample := carriers.sample(remote, p.pathRelayMatchesLocked, selected, available, p.bindingLocked().revision(), p.peerRTT)
	// sampling can cross an authority deadline even while Bound.mu is held.
	if !p.deliveryCurrentLocked() {
		return path
	}
	return observability.ProjectNetworkPath(path, sample, time.Now())
}
