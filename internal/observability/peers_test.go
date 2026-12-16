//go:build !js || !wasm

package observability

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRelayPeerTransferSeparatesCompletionsAndPreservesRawBytes(t *testing.T) {
	metrics := New("standalone")
	defer metrics.Shutdown(t.Context())
	send, receive := metrics.RelayByteObservers()
	send(5)
	send(8)
	receive(17)
	checkProgress := func() {
		t.Helper()
		points := metricFamily(t, metrics, "tnl_relay_copied_bytes_total").Metric
		if len(points) != 2 {
			t.Fatal("missing live forwarding directions", len(points))
		}
		for _, point := range points {
			want := float64(13)
			for _, label := range point.Label {
				if label.GetName() == "tnl_direction" && label.GetValue() == "publisher_to_visitor" {
					want = 17
				}
			}
			if got := point.GetCounter().GetValue(); got != want {
				t.Fatalf("live bytes=%g want=%g", got, want)
			}
		}
	}
	checkProgress()
	metrics.ObserveRelayTransfer(7, 11, nil)
	metrics.ObserveRelayPeerTransfer(13, 17, nil)
	metrics.ObserveRelayPeerTransfer(19, 23, context.Canceled)
	metrics.ObserveRelayPeerTransfer(-1, -1, context.DeadlineExceeded)
	checkProgress()
	for name, want := range map[string]float64{
		"tnl_relay_visitor_stream_completions_total":         1,
		"tnl_relay_shared_peer_connection_completions_total": 3,
	} {
		var got float64
		for _, point := range metricFamily(t, metrics, name).Metric {
			got += point.GetCounter().GetValue()
		}
		if got != want {
			t.Fatalf("%s=%g want=%g", name, got, want)
		}
	}
	for _, point := range metricFamily(t, metrics, "tnl_relay_forwarded_bytes_total").Metric {
		for _, label := range point.Label {
			if label.GetName() != "tnl_direction" {
				continue
			}
			want := float64(7 + 13 + 19)
			if label.GetValue() == "publisher_to_visitor" {
				want = 11 + 17 + 23
			}
			if got := point.GetCounter().GetValue(); got != want {
				t.Fatalf("%s raw bytes=%g want=%g", label.GetValue(), got, want)
			}
		}
	}
}

func TestRelayPeerMetricsAggregateStandaloneOwners(t *testing.T) {
	metrics := New("standalone")
	defer metrics.Shutdown(t.Context())
	var first atomic.Int64
	first.Store(96)
	metrics.RegisterRelayPeers(func() RelayPeerSnapshot {
		return RelayPeerSnapshot{Connections: 1, Visitors: first.Load()}
	})
	metrics.RegisterRelayPeers(func() RelayPeerSnapshot {
		return RelayPeerSnapshot{Connections: 2, Visitors: 12}
	})
	for _, visitors := range []int64{96, 0} {
		first.Store(visitors)
		response := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		for name, want := range map[string]int64{
			"tnl_relay_shared_peer_connections":          3,
			"tnl_relay_shared_peer_visitor_reservations": visitors + 12,
		} {
			line := fmt.Sprintf("%s %d\n", name, want)
			if !strings.Contains(response.Body.String(), line) {
				t.Fatal("standalone lost a relay owner or retained retired reservations", name, response.Body.String())
			}
		}
	}
}

func TestIngressPoolMetricsSeparateConnectionAndPeerLimits(t *testing.T) {
	metrics := New("ingress")
	defer metrics.Shutdown(t.Context())
	var connections atomic.Int64
	connections.Store(2)
	metrics.RegisterIngressPool(func() IngressPoolSnapshot {
		return IngressPoolSnapshot{RelayConnections: connections.Load(), RelayConnectionLimit: 8, PeerLimit: 4}
	})
	for _, count := range []int64{2, 0} {
		connections.Store(count)
		response := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		for _, line := range []string{
			fmt.Sprintf("tnl_ingress_relay_connections %d\n", count),
			`tnl_admission_limit{tnl_capacity_resource="ingress_relay_connections"} 8`,
			`tnl_admission_limit{tnl_capacity_resource="ingress_shared_peers"} 4`,
		} {
			if !strings.Contains(response.Body.String(), line) {
				t.Fatal("pool observation missing", line, response.Body.String())
			}
		}
	}
}
