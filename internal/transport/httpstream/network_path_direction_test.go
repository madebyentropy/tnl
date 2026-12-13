package httpstream

import (
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

func TestNetworkPathDirectionalHeaders(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	observedAt := now.Add(-time.Second)
	for _, access := range []string{"public", "connector"} {
		for _, to := range []string{"direct", "relay"} {
			for _, from := range []string{"direct", "relay"} {
				t.Run(access+"/"+to+"/"+from, func(t *testing.T) {
					path := observability.NetworkPath{
						AccessPath: access, IngressID: "ingress", IngressRunID: "ingress-run", IngressRegion: "ingress-region",
						PublisherRTTMillis: 17.25, PublisherRTTObservedAt: observedAt,
						ToPublisher: observability.NetworkDirection{
							Delivery: to, ObservedAt: observedAt,
							RelayServiceID: "to-service", RelayID: "to-relay", RelayRunID: "to-run", RelayRegion: "to-region",
							PublisherConnectionID: "to-connection", ConnectionSlot: 0, ConnectionAssignmentRevision: 11,
							IngressRelayTransport: "quic", IngressRelayRTTMillis: 2, IngressRelayRTTObservedAt: observedAt,
							ConnectorRelayTransport: "wss", ConnectorRelayRTTMillis: 3, ConnectorRelayRTTObservedAt: observedAt,
							RelayPublisherTransport: "wss", RelayPublisherRTTMillis: 4, RelayPublisherRTTObservedAt: observedAt,
						},
						FromPublisher: observability.NetworkDirection{
							Delivery: from, ObservedAt: observedAt,
							RelayServiceID: "from-service", RelayID: "from-relay", RelayRunID: "from-run", RelayRegion: "from-region",
							PublisherConnectionID: "from-connection", ConnectionSlot: 1, ConnectionAssignmentRevision: 23,
							IngressRelayTransport: "wss", IngressRelayRTTMillis: 5, IngressRelayRTTObservedAt: observedAt,
							ConnectorRelayTransport: "quic", ConnectorRelayRTTMillis: 6, ConnectorRelayRTTObservedAt: observedAt,
							RelayPublisherTransport: "quic", RelayPublisherRTTMillis: 7, RelayPublisherRTTObservedAt: observedAt,
						},
					}
					want := map[string]string{
						"Tnl-Access-Path": access, "Tnl-Publisher-Rtt-Ms": "17.250", "Tnl-Publisher-Rtt-Observed-At": "2026-12-10T11:59:59Z",
						"Tnl-To-Publisher-Delivery": to, "Tnl-To-Publisher-Delivery-Observed-At": "2026-12-10T11:59:59Z",
						"Tnl-From-Publisher-Delivery": from, "Tnl-From-Publisher-Delivery-Observed-At": "2026-12-10T11:59:59Z",
					}
					if access == "public" {
						want["Tnl-Ingress-Id"] = "ingress"
						want["Tnl-Ingress-Run-Id"] = "ingress-run"
						want["Tnl-Ingress-Region"] = "ingress-region"
					}
					if to == "relay" {
						maps.Copy(want, map[string]string{
							"Tnl-To-Publisher-Relay-Service-Id": "to-service", "Tnl-To-Publisher-Relay-Id": "to-relay",
							"Tnl-To-Publisher-Relay-Run-Id": "to-run", "Tnl-To-Publisher-Relay-Region": "to-region",
							"Tnl-To-Publisher-Publisher-Connection-Id": "to-connection", "Tnl-To-Publisher-Publisher-Connection-Slot": "0",
							"Tnl-To-Publisher-Publisher-Connection-Assignment-Revision": "11",
							"Tnl-To-Publisher-Relay-Publisher-Transport":                "wss",
							"Tnl-To-Publisher-Relay-Publisher-Rtt-Ms":                   "4.000",
							"Tnl-To-Publisher-Relay-Publisher-Rtt-Observed-At":          "2026-12-10T11:59:59Z",
						})
						if access == "public" {
							want["Tnl-To-Publisher-Ingress-Relay-Transport"] = "quic"
							want["Tnl-To-Publisher-Ingress-Relay-Rtt-Ms"] = "2.000"
							want["Tnl-To-Publisher-Ingress-Relay-Rtt-Observed-At"] = "2026-12-10T11:59:59Z"
						} else {
							want["Tnl-To-Publisher-Connector-Relay-Transport"] = "wss"
							want["Tnl-To-Publisher-Connector-Relay-Rtt-Ms"] = "3.000"
							want["Tnl-To-Publisher-Connector-Relay-Rtt-Observed-At"] = "2026-12-10T11:59:59Z"
						}
					}
					if from == "relay" {
						maps.Copy(want, map[string]string{
							"Tnl-From-Publisher-Relay-Service-Id": "from-service", "Tnl-From-Publisher-Relay-Id": "from-relay",
							"Tnl-From-Publisher-Relay-Run-Id": "from-run", "Tnl-From-Publisher-Relay-Region": "from-region",
							"Tnl-From-Publisher-Publisher-Connection-Id": "from-connection", "Tnl-From-Publisher-Publisher-Connection-Slot": "1",
							"Tnl-From-Publisher-Publisher-Connection-Assignment-Revision": "23",
							"Tnl-From-Publisher-Relay-Publisher-Transport":                "quic",
							"Tnl-From-Publisher-Relay-Publisher-Rtt-Ms":                   "7.000",
							"Tnl-From-Publisher-Relay-Publisher-Rtt-Observed-At":          "2026-12-10T11:59:59Z",
						})
						if access == "public" {
							want["Tnl-From-Publisher-Ingress-Relay-Transport"] = "wss"
							want["Tnl-From-Publisher-Ingress-Relay-Rtt-Ms"] = "5.000"
							want["Tnl-From-Publisher-Ingress-Relay-Rtt-Observed-At"] = "2026-12-10T11:59:59Z"
						} else {
							want["Tnl-From-Publisher-Connector-Relay-Transport"] = "quic"
							want["Tnl-From-Publisher-Connector-Relay-Rtt-Ms"] = "6.000"
							want["Tnl-From-Publisher-Connector-Relay-Rtt-Observed-At"] = "2026-12-10T11:59:59Z"
						}
					}
					got := pathHeadersAt(path, now)
					maps.DeleteFunc(got, func(_, value string) bool { return value == "" })
					if !maps.Equal(got, want) {
						t.Fatalf("headers = %#v, want %#v", got, want)
					}
					for name := range got {
						if !reservedPathHeaders[strings.ToLower(name)] {
							t.Fatal("diagnostic is not protected from spoofing", name)
						}
					}
				})
			}
		}
	}
}

func TestNetworkPathObservationsExpireIndependently(t *testing.T) {
	now := time.Now()
	for _, access := range []string{"public", "connector"} {
		for _, observed := range []struct {
			name  string
			at    time.Time
			fresh bool
		}{
			{"missing", time.Time{}, false},
			{"fresh", now.Add(-time.Second), true},
			{"boundary", now.Add(-observability.RTTMaxAge), true},
			{"stale", now.Add(-observability.RTTMaxAge - time.Nanosecond), false},
			{"future", now.Add(time.Second), false},
		} {
			t.Run(access+"/"+observed.name, func(t *testing.T) {
				path := responseTestPath()
				path.AccessPath = access
				path.PublisherRTTObservedAt = observed.at
				path.ToPublisher.ObservedAt = now
				path.ToPublisher.IngressRelayRTTObservedAt = observed.at
				path.ToPublisher.ConnectorRelayTransport = "wss"
				path.ToPublisher.ConnectorRelayRTTMillis = 7.5
				path.ToPublisher.ConnectorRelayRTTObservedAt = observed.at
				path.ToPublisher.RelayPublisherRTTObservedAt = now
				path.FromPublisher = path.ToPublisher
				path.FromPublisher.ObservedAt = observed.at
				headers := pathHeadersAt(path, now)
				hop := "Ingress"
				if access == "connector" {
					hop = "Connector"
				}
				for _, prefix := range []string{"Tnl-Publisher", "Tnl-To-Publisher-" + hop + "-Relay"} {
					if (headers[prefix+"-Rtt-Ms"] != "") != observed.fresh || (headers[prefix+"-Rtt-Observed-At"] != "") != observed.fresh {
						t.Fatal("RTT freshness did not match its own observation", prefix, headers)
					}
				}
				if headers["Tnl-To-Publisher-Delivery"] != "relay" || headers["Tnl-To-Publisher-Relay-Publisher-Rtt-Ms"] != "4.250" || headers["Tnl-To-Publisher-"+hop+"-Relay-Transport"] == "" {
					t.Fatal("one expired RTT hid current delivery or other observations", headers)
				}
				if (headers["Tnl-From-Publisher-Delivery"] != "") != observed.fresh {
					t.Fatal("direction freshness did not match its own observation", headers)
				}
				if !observed.fresh {
					for name, value := range headers {
						if strings.HasPrefix(name, "Tnl-From-Publisher-") && value != "" {
							t.Fatal("expired direction retained attribution", name, value)
						}
					}
				}
			})
		}
	}
}

func TestNetworkPathNeverInventsObservations(t *testing.T) {
	now := time.Now()
	for _, value := range []float64{0, -1, math.Inf(1), math.NaN()} {
		path := responseTestPath()
		path.PublisherRTTMillis = value
		path.PublisherRTTObservedAt = now
		path.ToPublisher.ObservedAt = now
		path.ToPublisher.IngressRelayRTTObservedAt = now
		path.ToPublisher.RelayPublisherRTTObservedAt = now
		headers := pathHeadersAt(path, now)
		if headers["Tnl-Publisher-Rtt-Ms"] != "" || headers["Tnl-Publisher-Rtt-Observed-At"] != "" || headers["Tnl-To-Publisher-Ingress-Relay-Rtt-Ms"] != "72.125" || headers["Tnl-To-Publisher-Relay-Publisher-Rtt-Ms"] != "4.250" {
			t.Fatal("missing peer RTT was synthesized from available hop RTTs", headers)
		}
		path.ToPublisher.IngressRelayRTTMillis = value
		path.ToPublisher.RelayPublisherRTTMillis = value
		headers = pathHeadersAt(path, now)
		for name, value := range headers {
			if strings.Contains(name, "-Rtt-") && value != "" {
				t.Fatal("missing peer RTT was synthesized or invalid hop RTT escaped", name, value)
			}
		}
	}
	path := responseTestPath()
	path.ToPublisher = observability.NetworkDirection{Delivery: "relay", ObservedAt: now}
	path.FromPublisher = observability.NetworkDirection{Delivery: "unknown", ObservedAt: now, RelayID: "unused"}
	headers := pathHeadersAt(path, now)
	if headers["Tnl-To-Publisher-Publisher-Connection-Slot"] != "" || headers["Tnl-To-Publisher-Publisher-Connection-Assignment-Revision"] != "" || headers["Tnl-From-Publisher-Delivery"] != "" || headers["Tnl-From-Publisher-Relay-Id"] != "" {
		t.Fatal("unknown binding or direction was invented", headers)
	}
	legacy := `{
		"version": 1,
		"relay_service_id": "old-service", "relay_id": "old-relay", "relay_run_id": "old-run", "relay_region": "old-region",
		"publisher_connection_id": "old-connection", "connection_slot": 1, "connection_assignment_revision": "23",
		"publisher_transport": "quic", "ingress_relay_transport": "wss",
		"ingress_relay_rtt_ms": 12, "ingress_relay_rtt_observed_at": "` + now.UTC().Format(time.RFC3339Nano) + `",
		"publisher_rtt_ms": 7, "publisher_rtt_observed_at": "` + now.UTC().Format(time.RFC3339Nano) + `"
	}`
	if err := json.Unmarshal([]byte(legacy), &path); err != nil {
		t.Fatal(err)
	}
	for _, access := range []string{"", "public", "connector", "unknown"} {
		path.AccessPath = access
		headers := pathHeadersAt(path, now)
		for name, value := range headers {
			if value != "" && name != "Tnl-Access-Path" {
				t.Fatal("legacy observation supplied directional, singular, or peer RTT headers", name, value)
			}
		}
		if access == "" || access == "unknown" {
			if headers["Tnl-Access-Path"] != "" || headers["Tnl-Publisher-Rtt-Ms"] != "" {
				t.Fatal("unknown access was inferred from legacy producer facts", headers)
			}
		}
	}
}

func TestNetworkPathRequestFreezesDirectionalSource(t *testing.T) {
	path := responseTestPath()
	calls := 0
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request = request.WithContext(observability.WithNetworkPathSource(request.Context(), func() observability.NetworkPath {
		calls++
		return path
	}))
	var requestHeaders http.Header
	recorder := httptest.NewRecorder()
	NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		AllowResponsePathDetails(r)
		requestHeaders = r.Header.Clone()
		path.ToPublisher.Delivery = "direct"
		path.FromPublisher.Delivery = "relay"
		path.PublisherRTTMillis = 999
		frozen, ok := observability.NetworkPathFromContext(r.Context())
		if !ok || calls != 1 || frozen.ToPublisher.Delivery != "relay" || frozen.FromPublisher.Delivery != "direct" || frozen.PublisherRTTMillis != 28.75 {
			t.Fatal("handler did not retain its request snapshot", frozen, calls)
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recorder, request)
	for name, values := range requestHeaders {
		if reservedPathHeaders[strings.ToLower(name)] && recorder.Result().Header.Get(name) != values[0] {
			t.Fatal("response refreshed the request snapshot", name, recorder.Result().Header)
		}
	}
	if calls != 1 {
		t.Fatal("source was observed again", calls)
	}
}
