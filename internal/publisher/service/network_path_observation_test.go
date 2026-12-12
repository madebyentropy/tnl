package service

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func publicObservationFixture() (*publicPeerObservations, tunnelv1.ServiceForwardingHeader, tunnelv1.NetworkPathObservation) {
	now := time.Now()
	p := &publicPeerObservations{peerID: "ipp_" + strings.Repeat("P", 22), serviceID: "svc_" + strings.Repeat("S", 22), runID: "srun_" + strings.Repeat("R", 22)}
	h := tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{
		ServiceID: p.serviceID, ServiceRunID: p.runID, VisitorConnectionID: "vc_" + strings.Repeat("V", 22),
		PublicService: &tunnelv1.PublicServiceAdmission{IngressID: "ingress", IngressRunID: "ir_" + strings.Repeat("I", 22)}},
		NetworkPath: &tunnelv1.ServiceNetworkPath{IngressRegion: "local"}}
	slot := uint8(0)
	o := tunnelv1.NetworkPathObservation{Version: 1, Number: 1, AccessPath: "public", PeerID: p.peerID, ServiceID: p.serviceID,
		ServiceRunID: p.runID, BindingGeneration: 1, ObservedAt: now, Delivery: "relay", ConnectionSlot: &slot}
	for i := range 2 {
		r := tunnelv1.NetworkPathRelay{Connection: tunnelv1.ServicePublisherConnectionRef{
			ServiceID: p.serviceID, ServiceRunID: p.runID, RunNumber: 1, PublisherConnectionID: "pc_" + strings.Repeat(string(rune('A'+i)), 22),
			ConnectionSlot: uint8(i), ConnectionAssignmentRevision: 3, RelayServiceID: "relay"},
			RelayID: "relay", RelayRunID: "rr_" + strings.Repeat(string(rune('A'+i)), 22), RelayLeaseRevision: 1, CarrierRevision: 7,
			Region: []string{"aws:us-west-1", "aws:eu-west-1"}[i],
			Hop:    tunnelv1.NetworkPathHop{Transport: "quic", RTTMillis: float64(10 + i), ObservedAt: now}}
		p.carriers[i] = publicPathCarrier{relay: r, current: func() bool { return true },
			source: publisherPathSource{transport: tunnel.TransportWSS, rtt: func() muxsession.RTTSample {
				return muxsession.RTTSample{Duration: time.Duration(20+i) * time.Millisecond, ObservedAt: now}
			}}}
		o.Relays = append(o.Relays, r)
	}
	return p, h, o
}

func TestNetworkPathPeerRejectsStaleReplayAndReplacement(t *testing.T) {
	p, h, original := publicObservationFixture()
	p.observe(original)
	for _, change := range []func(*tunnelv1.NetworkPathObservation){
		func(o *tunnelv1.NetworkPathObservation) { o.Number = 1; o.Delivery, o.ConnectionSlot = "direct", nil },
		func(o *tunnelv1.NetworkPathObservation) { o.AccessPath = "connector" },
		func(o *tunnelv1.NetworkPathObservation) { o.BindingGeneration++ },
		func(o *tunnelv1.NetworkPathObservation) { o.Relays[0].Connection.ConnectionAssignmentRevision++ },
		func(o *tunnelv1.NetworkPathObservation) { o.Relays[0].CarrierRevision++ },
		func(o *tunnelv1.NetworkPathObservation) { o.Relays[0].RelayRunID = "rr_" + strings.Repeat("Z", 22) },
		func(o *tunnelv1.NetworkPathObservation) { o.ObservedAt = time.Now().Add(-2 * time.Minute) },
		func(o *tunnelv1.NetworkPathObservation) { o.ObservedAt = time.Now().Add(time.Minute) },
	} {
		o, _ := original.Fresh(time.Now())
		o.Number++
		change(&o)
		p.observe(o)
		if p.remote.number != original.Number || p.remote.value.Delivery != "relay" {
			t.Fatal("invalid or replayed observation replaced current sample", o)
		}
	}
	p.carriers[0].current = func() bool { return false }
	path := p.snapshot(h, peer.DeliveryObservation{}, false, nil)
	if path.ToPublisher.Delivery != "" {
		t.Fatal("retired carrier retained remote selection", path)
	}
	// even if a successor is current, a predecessor's local selection cannot
	// be attributed to it.
	slot := peer.NewCarrierSlot()
	defer slot.Close()
	p.carriers[1].observation.Carrier = slot.Generation()
	old := peer.DeliveryObservation{Path: 1, Binding: peer.BindingRevision{PairID: p.peerID, Generation: 1}, ObservedAt: time.Now()}
	if path := p.snapshot(h, old, true, nil); path.FromPublisher.Delivery != "" {
		t.Fatal("selection from another carrier token was relabeled", path)
	}
}

func TestNetworkPathOrdinaryRelayDoesNotBecomePeerRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, h, _ := publicObservationFixture()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var sampledAt time.Time
		retire := false
		ctx = context.WithValue(ctx, publisherTransportKey{}, publisherPathSource{transport: tunnel.TransportQUIC,
			rtt: func() muxsession.RTTSample {
				// estimator reads may finish after the request's first clock read.
				time.Sleep(time.Nanosecond)
				sampledAt = time.Now()
				if retire {
					cancel()
				}
				return muxsession.RTTSample{Duration: 7 * time.Millisecond, ObservedAt: sampledAt}
			}})
		path, _ := observability.NetworkPathFromContext(withNetworkPath(ctx, h))
		if path.PublisherRTTMillis != 0 || path.ToPublisher.RelayPublisherRTTMillis != 7 || path.FromPublisher != path.ToPublisher ||
			path.ToPublisher.RelayPublisherRTTObservedAt != sampledAt {
			t.Fatal("fresh outer sample was discarded or mislabeled as peer RTT", path)
		}
		h.Peer = &tunnelv1.ServicePeerOffer{PeerID: "bootstrap"}
		path, _ = observability.NetworkPathFromContext(withNetworkPath(ctx, h))
		if path.ToPublisher.Delivery != "" || path.FromPublisher.Delivery != "" || path.PublisherRTTMillis != 0 {
			t.Fatal("bootstrap header manufactured peer selection", path)
		}
		h.Peer, retire = nil, true
		path, _ = observability.NetworkPathFromContext(withNetworkPath(ctx, h))
		if path.ToPublisher != (observability.NetworkDirection{}) || path.FromPublisher != (observability.NetworkDirection{}) {
			t.Fatal("request canceled during sampling retained an observation", path)
		}
	})
}

func TestNetworkPathRechecksPhysicalCarrierAfterSampling(t *testing.T) {
	for _, test := range []struct {
		name              string
		retired, selected int
		to, from          string
	}{
		{"both", 0, 0, "", ""},
		{"to publisher", 0, 1, "", "relay"},
		{"from publisher", 1, 1, "relay", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, h, o := publicObservationFixture()
			p.observe(o)
			current := true
			p.carriers[test.retired].current = func() bool { return current }
			p.carriers[test.retired].source.rtt = func() muxsession.RTTSample {
				current = false
				return muxsession.RTTSample{Duration: time.Millisecond, ObservedAt: time.Now()}
			}
			selected := peer.DeliveryObservation{Path: test.selected, Binding: peer.BindingRevision{PairID: p.peerID, Generation: 1}, ObservedAt: time.Now()}
			if path := p.snapshot(h, selected, true, nil); path.ToPublisher.Delivery != test.to || path.FromPublisher.Delivery != test.from {
				t.Fatal("carrier retirement was ignored or erased another carrier", path)
			}
		})
	}
}

func TestNetworkPathConnectorRechecksAuthorityAfterSampling(t *testing.T) {
	for _, end := range []string{"current", "expired", "canceled"} {
		t.Run(end, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, p, _, _, _ := connectorPeerFixture(t, "unused:1", time.Second)
				p.observeConnectorPath(tunnelv1.NetworkPathObservation{Version: 1, Number: 1, AccessPath: "connector",
					ServiceID: p.identity.serviceID, ServiceRunID: p.identity.runID, PeerID: p.identity.pairID,
					BindingGeneration: p.network.generation, Delivery: "direct", ObservedAt: time.Now()})
				p.peerRTT = func() muxsession.RTTSample {
					time.Sleep(time.Nanosecond)
					switch end {
					case "expired":
						time.Sleep(time.Until(p.lease.until))
					case "canceled":
						p.cancel()
					}
					return muxsession.RTTSample{Duration: 7 * time.Millisecond, ObservedAt: time.Now()}
				}
				path := p.connectorNetworkPath("visitor", "trace")
				if end == "current" {
					if path.PublisherRTTMillis != 7 || path.ToPublisher.Delivery != "direct" {
						t.Fatal("sampling lost current peer observations", path)
					}
				} else if path.PublisherRTTMillis != 0 || !path.PublisherRTTObservedAt.IsZero() ||
					path.ToPublisher != (observability.NetworkDirection{}) || path.FromPublisher != (observability.NetworkDirection{}) {
					t.Fatal("authority ended during sampling but observations survived", path)
				}
				if path.AccessPath != "connector" || path.VisitorConnectionID != "visitor" || path.TraceParent != "trace" {
					t.Fatal("authority check erased correlation facts", path)
				}
			})
		})
	}
}
