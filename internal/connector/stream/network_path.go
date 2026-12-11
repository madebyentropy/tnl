package stream

import (
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func (p *connectorConnection) pathObservation() tunnelv1.NetworkPathObservation {
	selected, available := p.endpoint.ObserveDelivery()
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	binding := connectorBindingRevision(p.pair)
	o := tunnelv1.NetworkPathObservation{
		Version: 1, AccessPath: "connector", ServiceID: p.pair.ServiceId, ServiceRunID: p.pair.ServiceRunId,
		PeerID: binding.PairID, BindingGeneration: binding.Generation, OperationID: binding.OperationID,
		BindingChallenge: binding.Challenge, ObservedAt: now,
	}
	if p.ctx.Err() != nil || p.closing || !p.authorityCurrentLocked(now) || !p.preparedUntil.After(now) ||
		p.recoveryState == connectorRebinding {
		// an unknown heartbeat retains the diagnostic channel through repair;
		// it does not refresh a selection or any hop measurement.
		return o
	}
	for slot, path := range p.paths {
		leg := path.leg
		if leg == nil || path.carrier == nil || !leg.until.After(now) ||
			!path.carrier.Current(leg.observation.Carrier) || leg.relay != p.pair.Relays[slot] ||
			leg.proof.DeliveryGeneration != binding.Generation {
			continue
		}
		sample := leg.session.RTT()
		if !path.carrier.Current(leg.observation.Carrier) {
			continue
		}
		relay := leg.relay
		o.Relays = append(o.Relays, tunnelv1.NetworkPathRelay{
			Connection: tunnelv1.ServicePublisherConnectionRef{ServiceID: o.ServiceID, ServiceRunID: o.ServiceRunID,
				RunNumber: uint64(p.pair.RunNumber), PublisherConnectionID: relay.PublisherConnectionId, ConnectionSlot: uint8(slot),
				ConnectionAssignmentRevision: uint64(relay.AssignmentRevision), RelayServiceID: relay.RelayLease.RelayServiceId},
			RelayID: relay.RelayLease.RelayId, RelayRunID: relay.RelayLease.RelayRunId, RelayLeaseRevision: uint64(relay.RelayLease.RelayLeaseRevision),
			Hop: tunnelv1.NetworkPathHop{Transport: string(leg.transport), RTTMillis: float64(sample.Duration) / float64(time.Millisecond), ObservedAt: sample.ObservedAt},
		})
		if available && selected.Binding == binding && selected.Path == slot && selected.Carrier == leg.observation.Carrier {
			s := uint8(slot)
			o.Delivery, o.ConnectionSlot, o.ObservedAt = "relay", &s, selected.ObservedAt
		}
	}
	if available && selected.Binding == binding && selected.Path == peer.Direct {
		o.Delivery, o.ObservedAt = "direct", selected.ObservedAt
	}
	return o
}
