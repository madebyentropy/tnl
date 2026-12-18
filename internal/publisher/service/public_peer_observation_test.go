package service

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerObservationHooksUseExactClaimAndAuthenticatedRenewal(t *testing.T) {
	f := newPublicCarrierFixture(t)
	f.header.NetworkPath = &tunnelv1.ServiceNetworkPath{Version: 1, RelayRegion: "local"}
	claimed, _ := newClaimedTestPair(t, f.peer.bound, 0, nil)
	claimed.packets = f.claimed.packets
	f.claimed = claimed
	setup, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	opened := claimedAwait(t, f.open(setup, 1, func(exchange io.ReadWriter) error {
		return activatePublicCarrier(exchange, f.peer.id, 1)
	}))
	if opened.err != nil {
		t.Fatal(opened.err)
	}
	defer opened.connection.Close()
	carrier := f.peer.observations.carriers[0]
	if carrier.current == nil || !carrier.current() || carrier.relay.Connection != claimed.ref ||
		carrier.source.transport != claimed.transport || carrier.relay.Region != "local" {
		t.Fatal("installed carrier did not retain its exact claim and authenticated region")
	}
	slot := uint8(0)
	o := tunnelv1.NetworkPathObservation{Version: 1, Number: 1, AccessPath: "public", ServiceID: f.header.ServiceID,
		ServiceRunID: f.header.ServiceRunID, PeerID: f.peer.id, BindingGeneration: 1, Delivery: "relay",
		ObservedAt: time.Now(), ConnectionSlot: &slot, Relays: []tunnelv1.NetworkPathRelay{carrier.relay}}
	o.Relays[0].Hop = tunnelv1.NetworkPathHop{Transport: "quic", RTTMillis: 11, ObservedAt: time.Now()}
	o.Relays[0].Region = "unverified"
	h, offer := f.header, *f.header.Peer
	offer.Mode = tunnelv1.ServicePeerRenew
	h.Peer = &offer
	h.NetworkPath = &tunnelv1.ServiceNetworkPath{Observation: &o}
	proof, err := visitortoken.SignServicePeer(f.child, h, f.peer.key)
	if err != nil {
		t.Fatal(err)
	}
	message := tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlRenew, Header: &h, Proof: proof.Proof}
	if err := f.peer.controlRequest(t.Context(), message); err != nil {
		t.Fatal(err)
	}
	selected := peer.DeliveryObservation{Path: 0, Binding: peer.BindingRevision{PairID: f.peer.id, Generation: 1},
		Carrier: f.peer.paths[0].Generation(), ObservedAt: time.Now()}
	path := f.peer.observations.snapshot(h, selected, true, nil)
	if path.ToPublisher.Delivery != "relay" || path.FromPublisher.Delivery != "relay" ||
		path.ToPublisher.RelayRegion != "local" || path.FromPublisher.RelayRegion != "local" ||
		path.ToPublisher.RelayPublisherTransport != "wss" || path.ToPublisher.IngressRelayRTTMillis != 11 ||
		path.PublisherRTTMillis != 0 {
		t.Fatal("renewal did not reach the public observation source", path)
	}
	o.Number++
	o.BindingGeneration++
	if err := f.peer.controlRequest(t.Context(), message); err != nil || f.peer.observations.remote.number != 1 {
		t.Fatal("bad diagnostics changed valid authority renewal", err)
	}
	o.BindingGeneration--
	message.Proof = append([]byte(nil), proof.Proof...)
	message.Proof[0] ^= 1
	if err := f.peer.controlRequest(t.Context(), message); err == nil || f.peer.observations.remote.number != 1 {
		t.Fatal("unauthenticated renewal changed diagnostics", err)
	}
}
