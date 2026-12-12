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
	var sample observability.NetworkPathSample
	project := func() observability.NetworkPath {
		// sampling can cross an authority deadline even while Bound.mu is held.
		if !p.deliveryCurrentLocked() {
			return path
		}
		return observability.ProjectNetworkPath(path, sample, time.Now())
	}
	if p.peerRTT != nil {
		rtt := p.peerRTT()
		sample.PublisherRTT = tunnelv1.NetworkPathHop{RTTMillis: float64(rtt.Duration) / float64(time.Millisecond), ObservedAt: rtt.ObservedAt}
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
			sample.ToPublisher = observability.NetworkDirectionSample{Delivery: "direct", ObservedAt: remote.ObservedAt}
		} else if remote.ConnectionSlot != nil {
			if r := relays[*remote.ConnectionSlot]; r != nil {
				c := p.deliverySlots[*remote.ConnectionSlot]
				hop := samplePathHop(c.pathSource())
				if p.pathRelayMatchesLocked(*r) {
					sample.ToPublisher = observability.NetworkDirectionSample{Delivery: "relay", ObservedAt: remote.ObservedAt, Relay: *r, PublisherHop: hop}
				}
			}
		}
	}
	if !available || selected.Binding != p.bindingLocked().revision() ||
		!tunnelv1.NetworkPathTimeFresh(selected.ObservedAt, time.Now()) {
		return project()
	}
	if selected.Path == peer.Direct {
		sample.FromPublisher = observability.NetworkDirectionSample{Delivery: "direct", ObservedAt: selected.ObservedAt}
		return project()
	}
	slot := selected.Path
	if slot < 0 || slot > 1 || selected.Carrier != p.pathCarriers[slot].Carrier {
		return project()
	}
	c := p.deliverySlots[slot]
	if c == nil || p.bound.packetSlots[slot] != c || p.packetPaths[slot] == nil || !p.packetPaths[slot].Current(selected.Carrier) {
		return project()
	}
	r := p.network.relays[slot]
	relay := tunnelv1.NetworkPathRelay{Connection: c.ref, RelayID: r.RelayLease.RelayId, RelayRunID: r.RelayLease.RelayRunId,
		RelayLeaseRevision: uint64(r.RelayLease.RelayLeaseRevision)}
	if remoteRelay := relays[slot]; remoteRelay != nil {
		relay.Hop = remoteRelay.Hop
	}
	hop := samplePathHop(c.pathSource())
	if p.pathRelayMatchesLocked(relay) {
		sample.FromPublisher = observability.NetworkDirectionSample{Delivery: "relay", ObservedAt: selected.ObservedAt, Relay: relay, PublisherHop: hop}
	}
	return project()
}
