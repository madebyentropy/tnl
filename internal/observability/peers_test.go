//go:build !js || !wasm

package observability

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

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
