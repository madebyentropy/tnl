package observability

import (
	"math"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestNetworkPathProjectionDirectionsAndIndependentHops(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, access := range []string{"public", "connector"} {
		for _, to := range []string{"direct", "relay"} {
			for _, from := range []string{"direct", "relay"} {
				t.Run(access+"/"+to+"/"+from, func(t *testing.T) {
					base := NetworkPath{Version: 2, AccessPath: access, ServiceID: "service", ServiceRunID: "run",
						VisitorConnectionID: "visitor", TraceParent: "trace"}
					if access == "public" {
						base.IngressID, base.IngressRunID, base.IngressRegion = "ingress", "ingress-run", "ingress-region"
					}
					sample := NetworkPathSample{PublisherRTT: tunnelv1.NetworkPathHop{RTTMillis: 42, ObservedAt: now}}
					for i, direction := range []*NetworkDirectionSample{&sample.ToPublisher, &sample.FromPublisher} {
						direction.Delivery, direction.ObservedAt = []string{to, from}[i], now.Add(-time.Duration(i+1)*time.Second)
						direction.Relay = tunnelv1.NetworkPathRelay{
							Connection: tunnelv1.ServicePublisherConnectionRef{RelayServiceID: "relay-service", PublisherConnectionID: "connection",
								ConnectionSlot: uint8(i), ConnectionAssignmentRevision: ^uint64(0)},
							RelayID: "relay", RelayRunID: "relay-run", Region: []string{"west", "east"}[i],
							Hop: tunnelv1.NetworkPathHop{Transport: "quic", RTTMillis: float64(10 + i), ObservedAt: now.Add(-3 * time.Second)},
						}
						direction.PublisherHop = tunnelv1.NetworkPathHop{Transport: "wss", RTTMillis: float64(20 + i), ObservedAt: now.Add(-4 * time.Second)}
					}
					got := ProjectNetworkPath(base, sample, now)
					want := base
					want.PublisherRTTMillis, want.PublisherRTTObservedAt = 42, now
					for i, direction := range []*NetworkDirection{&want.ToPublisher, &want.FromPublisher} {
						delivery := []string{to, from}[i]
						*direction = NetworkDirection{Delivery: delivery, ObservedAt: now.Add(-time.Duration(i+1) * time.Second)}
						if delivery == "direct" {
							continue
						}
						direction.RelayServiceID, direction.RelayID, direction.RelayRunID = "relay-service", "relay", "relay-run"
						direction.RelayRegion, direction.PublisherConnectionID = []string{"west", "east"}[i], "connection"
						direction.ConnectionSlot, direction.ConnectionAssignmentRevision = uint8(i), ^uint64(0)
						direction.RelayPublisherTransport, direction.RelayPublisherRTTMillis, direction.RelayPublisherRTTObservedAt = "wss", float64(20+i), now.Add(-4*time.Second)
						if access == "public" {
							direction.IngressRelayTransport, direction.IngressRelayRTTMillis, direction.IngressRelayRTTObservedAt = "quic", float64(10+i), now.Add(-3*time.Second)
						} else {
							direction.ConnectorRelayTransport, direction.ConnectorRelayRTTMillis, direction.ConnectorRelayRTTObservedAt = "quic", float64(10+i), now.Add(-3*time.Second)
						}
					}
					if got != want {
						t.Fatalf("projection = %+v, want %+v", got, want)
					}
					sample.ToPublisher.Relay.Region = "replacement"
					if got.ToPublisher.RelayRegion == "replacement" {
						t.Fatal("snapshot retained mutable source state")
					}
				})
			}
		}
	}
}

func TestNetworkPathProjectionExpiresSamplesIndependently(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, access := range []string{"public", "connector"} {
		for _, test := range []struct {
			name  string
			at    time.Time
			fresh bool
		}{
			{"missing", time.Time{}, false},
			{"fresh", now.Add(-time.Second), true},
			{"boundary", now.Add(-RTTMaxAge), true},
			{"expired", now.Add(-RTTMaxAge - time.Nanosecond), false},
			{"future", now.Add(time.Nanosecond), false},
		} {
			t.Run(access+"/"+test.name, func(t *testing.T) {
				sample := NetworkPathSample{
					PublisherRTT: tunnelv1.NetworkPathHop{RTTMillis: 42, ObservedAt: test.at},
					ToPublisher: NetworkDirectionSample{Delivery: "relay", ObservedAt: now,
						Relay:        tunnelv1.NetworkPathRelay{Hop: tunnelv1.NetworkPathHop{Transport: "quic", RTTMillis: 10, ObservedAt: test.at}},
						PublisherHop: tunnelv1.NetworkPathHop{Transport: "wss", RTTMillis: 20, ObservedAt: now}},
					FromPublisher: NetworkDirectionSample{Delivery: "direct", ObservedAt: test.at},
				}
				path := ProjectNetworkPath(NetworkPath{Version: 2, AccessPath: access}, sample, now)
				first, at, transport := path.ToPublisher.IngressRelayRTTMillis, path.ToPublisher.IngressRelayRTTObservedAt, path.ToPublisher.IngressRelayTransport
				if access == "connector" {
					first, at, transport = path.ToPublisher.ConnectorRelayRTTMillis, path.ToPublisher.ConnectorRelayRTTObservedAt, path.ToPublisher.ConnectorRelayTransport
				}
				if (path.PublisherRTTMillis == 42) != test.fresh || (!path.PublisherRTTObservedAt.IsZero()) != test.fresh ||
					(first == 10) != test.fresh || (!at.IsZero()) != test.fresh || (path.FromPublisher.Delivery == "direct") != test.fresh {
					t.Fatal("sample freshness changed", path)
				}
				if transport != "quic" || path.ToPublisher.Delivery != "relay" || path.ToPublisher.RelayPublisherRTTMillis != 20 {
					t.Fatal("expired measurement erased independent facts", path)
				}
			})
		}
	}
}

func TestNetworkPathProjectionUsesWireRTTLimitsWithoutSummingHops(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, value := range []float64{0, -1, 60_000, 60_001, math.NaN(), math.Inf(1)} {
		hop := tunnelv1.NetworkPathHop{Transport: "quic", RTTMillis: value, ObservedAt: now}
		sample := NetworkPathSample{PublisherRTT: hop,
			ToPublisher: NetworkDirectionSample{Delivery: "relay", ObservedAt: now,
				Relay: tunnelv1.NetworkPathRelay{Hop: hop}, PublisherHop: tunnelv1.NetworkPathHop{Transport: "wss", RTTMillis: 7, ObservedAt: now}}}
		// preexisting measurements must not survive a missing replacement.
		base := NetworkPath{Version: 2, AccessPath: "public", PublisherRTTMillis: 99,
			FromPublisher: NetworkDirection{Delivery: "relay", RelayID: "old"}}
		path := ProjectNetworkPath(base, sample, now)
		want := float64(0)
		if value == 60_000 {
			want = value
		}
		if path.PublisherRTTMillis != want || path.ToPublisher.IngressRelayRTTMillis != want ||
			path.ToPublisher.RelayPublisherRTTMillis != 7 || path.FromPublisher != (NetworkDirection{}) {
			t.Fatal("invalid peer RTT survived or was synthesized from hops", path)
		}
	}
}
