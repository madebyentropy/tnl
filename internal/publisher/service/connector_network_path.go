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
	if p.peerRTT != nil {
		sample := p.peerRTT()
		hop := (tunnelv1.NetworkPathHop{RTTMillis: float64(sample.Duration) / float64(time.Millisecond), ObservedAt: sample.ObservedAt}).Fresh(time.Now())
		path.PublisherRTTMillis, path.PublisherRTTObservedAt = hop.RTTMillis, hop.ObservedAt
	}
	remote, fresh := p.pathRemote.value.Fresh(time.Now())
	fresh = fresh && p.pathBindingMatchesLocked(remote)
	var relays [2]*tunnelv1.NetworkPathRelay
	if fresh {
		for _, r := range remote.Relays {
			if p.pathRelayMatchesLocked(r) {
				// connector pair contracts do not authenticate a relay region.
				r.Region = ""
				relays[r.Connection.ConnectionSlot] = &r
			}
		}
		if remote.Delivery == "direct" {
			path.ToPublisher = observability.NetworkDirection{Delivery: "direct", ObservedAt: remote.ObservedAt}
		} else if remote.ConnectionSlot != nil {
			if r := relays[*remote.ConnectionSlot]; r != nil {
				c := p.deliverySlots[*remote.ConnectionSlot]
				hop := samplePathHop(c.pathSource())
				if p.pathRelayMatchesLocked(*r) {
					path.ToPublisher = relayNetworkDirection(*r, remote.ObservedAt, "connector", hop)
				}
			}
		}
	}
	if !available || selected.Binding != p.bindingLocked().revision() ||
		!tunnelv1.NetworkPathTimeFresh(selected.ObservedAt, time.Now()) {
		return path
	}
	if selected.Path == peer.Direct {
		path.FromPublisher = observability.NetworkDirection{Delivery: "direct", ObservedAt: selected.ObservedAt}
		return path
	}
	slot := selected.Path
	if slot < 0 || slot > 1 || selected.Carrier != p.pathCarriers[slot].Carrier {
		return path
	}
	c := p.deliverySlots[slot]
	if c == nil || p.bound.packetSlots[slot] != c || p.packetPaths[slot] == nil || !p.packetPaths[slot].Current(selected.Carrier) {
		return path
	}
	r := p.network.relays[slot]
	relay := tunnelv1.NetworkPathRelay{Connection: c.ref, RelayID: r.RelayLease.RelayId, RelayRunID: r.RelayLease.RelayRunId,
		RelayLeaseRevision: uint64(r.RelayLease.RelayLeaseRevision)}
	if remoteRelay := relays[slot]; remoteRelay != nil {
		relay.Hop = remoteRelay.Hop
	}
	hop := samplePathHop(c.pathSource())
	if p.pathRelayMatchesLocked(relay) {
		path.FromPublisher = relayNetworkDirection(relay, selected.ObservedAt, "connector", hop)
	}
	return path
}
