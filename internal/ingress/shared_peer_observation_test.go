package ingress

import (
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestSharedPeerObservationPinsCarrierSessionAndRoutingRevision(t *testing.T) {
	relay, h := restorationPoolTuple(t, "127.0.0.1:443", "relay.test")
	h.Kind, h.SourceIP, h.VisitorConnectionID, h.PublicService.DestinationPort = tunnelv1.ServicePeerCarrierStream, "", "", 0
	authority, _, err := visitortoken.IssueVisitorSourceAuthority([32]byte{1}, tunnelv1.VisitorSourceAuthority{
		ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: h.RunNumber, EndpointRevision: 1,
		IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressLeaseRevision: h.PublicService.IngressLeaseRevision,
		VisitorPolicyRevision: 1, ValidUntil: h.ExpiresAt.Unix(),
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.Peer = &tunnelv1.ServicePeerOffer{PeerID: "ipp_" + strings.Repeat("P", 22), Revision: 1, Mode: tunnelv1.ServicePeerRenew, ServerName: "service.test", Authority: &authority}
	state := ServicePeerState{ServiceID: h.ServiceID, RunID: h.ServiceRunID, RunNumber: h.RunNumber, Ingress: *h.PublicService,
		Until: time.Now().Add(time.Minute), Relays: []ingressv1.ServiceRelay{relay}}
	sibling := relay
	sibling.ConnectionSlot = 1 - sibling.ConnectionSlot
	sibling.PublisherConnectionId = "pc_" + strings.Repeat("B", 22)
	state.Relays = append(state.Relays, sibling)
	var observations ingressPeerObservations
	var tokens [2]peer.DeliveryObservation
	for _, relay := range state.Relays {
		slot := relay.ConnectionSlot
		carrier := peer.NewCarrierSlot()
		t.Cleanup(func() { _ = carrier.Close() })
		tokens[slot].Carrier = carrier.Generation()
		header := h
		header.ConnectionSlot = uint8(slot)
		header.PublisherConnectionID = relay.PublisherConnectionId
		header.ConnectionAssignmentRevision = uint64(relay.ConnectionAssignmentRevision)
		observations.carriers[slot] = ingressPathCarrier{header: header, observation: tokens[slot], current: func() bool { return true },
			sample: func() tunnelv1.NetworkPathHop {
				return tunnelv1.NetworkPathHop{Transport: []string{"quic", "wss"}[slot], RTTMillis: float64(3 + slot), ObservedAt: time.Now()}
			}}
	}
	selected := tokens[relay.ConnectionSlot]
	selected.Path, selected.Binding, selected.ObservedAt = relay.ConnectionSlot, peer.BindingRevision{PairID: h.Peer.PeerID, Generation: 1}, time.Now()
	first := observations.header(h, state, selected, true).NetworkPath.Observation
	if first == nil || first.Validate() != nil || first.Delivery != "relay" || *first.ConnectionSlot != uint8(relay.ConnectionSlot) || len(first.Relays) != 2 {
		t.Fatal("producer lost observed selection or independent return-path hop", first)
	}
	for _, r := range first.Relays {
		slot := r.Connection.ConnectionSlot
		if r.Hop.Transport != []string{"quic", "wss"}[slot] || r.Hop.RTTMillis != float64(3+slot) {
			t.Fatal("first-hop sample used another carrier session", r)
		}
	}
	observations.carriers[selected.Path].observation = peer.DeliveryObservation{}
	replaced := observations.header(h, state, selected, true).NetworkPath.Observation
	if replaced == nil || replaced.Number <= first.Number || replaced.Delivery != "" {
		t.Fatal("selection from another physical carrier was reused", replaced)
	}
	selected.Path = peer.Direct
	direct := observations.header(h, state, selected, true).NetworkPath.Observation
	if direct == nil || direct.Delivery != "direct" || direct.ConnectionSlot != nil {
		t.Fatal("direct selection retained a relay slot", direct)
	}
	// a new routing assignment cannot relabel the installed predecessor's RTT.
	state.Relays[0].ConnectionAssignmentRevision++
	next := observations.header(h, state, selected, true).NetworkPath.Observation
	if next == nil || len(next.Relays) != 1 || next.Relays[0].Connection == tunnel.ServiceForwardingRef(observations.carriers[relay.ConnectionSlot].header) {
		t.Fatal("routing replacement reused a predecessor's measurement", next)
	}
	state.Until = time.Now().Add(-time.Second)
	if expired := observations.header(h, state, selected, true).NetworkPath.Observation; expired != nil {
		t.Fatal("expired authority produced an observation", expired)
	}
}
