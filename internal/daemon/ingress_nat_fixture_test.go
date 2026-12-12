package daemon

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/ingress"
)

func startIngressNATHTTP(t *testing.T, _ context.Context) string {
	t.Helper()
	target := newPublicUpgradeTarget(t)
	// no publisher or visitor exists until this target is returned. retain the
	// shared tracked upgrade target and add only the NAT composition's assertion.
	handler := target.server.Config.Handler
	target.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := r.Header.Get("X-Forwarded-For")
		if source != "192.0.2.44" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Real-IP") != "" {
			t.Error("public peer replaced the admitted visitor source", source)
		}
		connectorNATWrite(t, "ingress.source", source)
		handler.ServeHTTP(w, r)
	})
	t.Cleanup(func() {
		if target.requests.Load() != 1 {
			t.Error("NAT delivery changes reopened or replayed the HTTP upgrade", target.requests.Load())
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cursor := 0
		if _, err := target.closed.next(cleanup, &cursor); err != nil {
			t.Error("closing the public visitor did not close its original target", err)
		}
		t.Logf("ingress upgrade requests=%d retained messages=%d", target.requests.Load(), target.messages.Load())
	})
	return target.address()
}

func startIngressNATRuntime(t *testing.T, ctx context.Context, scenario connectorNATScenario) (*privateSeparatedFixture, *ingressRuntime, <-chan privateObservation) {
	t.Helper()
	config := connectorNATControlConfig()
	connectorNATAwait(t, ctx, "ingress.control", &config.PrivateControlListen)
	owner := newRuntimeTopology(t)
	transport := &http.Transport{TLSClientConfig: connectorNATTLS(t)}
	owner.cleanupResource(t, transport.CloseIdleConnections)
	f := &privateSeparatedFixture{
		owner: owner, roots: connectorNATTLS(t), visitorRoots: connectorNATTLS(t),
		controlConfig: config, defaultTiming: true,
		serviceHTTP: &http.Client{Transport: transport, Timeout: 10 * time.Second},
	}
	var observation connectorNATObservation
	opened := make(chan privateObservation, 1)
	process := startSeparatedPrivateIngressRuntime(t, f, 0, opened, false, func(config *ingress.ForwarderConfig) {
		config.PathSelection = scenario.PathSelection
		// connector names identify the left network namespace, including its
		// existing evidence files. this observer is attached to real ingress.
		config.PeerConnectivity = observation.options(t, "connector")
	})
	return f, process.ingresses[0], opened
}

func ingressNATRequireAdmission(t *testing.T, ctx context.Context, opened <-chan privateObservation) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case observation := <-opened:
		header := observation.header
		if header.Peer == nil || header.PublicService == nil || header.SourceIP != "192.0.2.44" {
			t.Fatal("NAT visitor did not receive source-bound public peer admission")
		}
		connectorNATWrite(t, "ingress.admission", struct {
			Source string
			Peer   bool
		}{header.SourceIP, true})
	case <-ctx.Done():
		t.Fatal("public peer admission was not observed", ctx.Err())
	}
}

func ingressNATRequireRetainedPeer(t *testing.T, runtime *ingressRuntime) {
	t.Helper()
	snapshot := runtime.forwarder.PeerSnapshot()
	if snapshot.Peers != 1 || snapshot.Visitors != 1 {
		t.Fatal("public NAT exchange did not retain one peer and visitor", snapshot)
	}
}

func ingressNATRequireWSS(t *testing.T, ctx context.Context, network *connectorNATNetwork) {
	t.Helper()
	var transports [2]string
	connectorNATAwait(t, ctx, "publisher.transports", &transports)
	if transports != [2]string{"wss", "wss"} {
		t.Fatal("UDP-blocked publisher did not use real WSS", transports)
	}
	network.apply(t, ctx, "evidence")
	for _, router := range []string{"router-a", "router-b"} {
		var rules struct {
			NFTables []struct {
				Counter *struct {
					Name    string
					Packets uint64
				}
			}
		}
		connectorNATAwait(t, ctx, router+"-counters.json", &rules)
		counters := make(map[string]uint64)
		for _, entry := range rules.NFTables {
			if entry.Counter != nil {
				counters[entry.Counter.Name] = entry.Counter.Packets
			}
		}
		if counters["udp_blocked"] == 0 || counters["relay_tcp"] == 0 {
			t.Fatal("WSS requires actual blocked UDP and TCP/TLS relay traffic on both sides", router, counters)
		}
	}
	for _, side := range []string{"connector", "publisher"} {
		var observation connectorNATObservation
		connectorNATAwait(t, ctx, side+".connectivity", &observation)
		for _, state := range observation.States {
			if state == "direct" {
				t.Fatal("UDP-blocked ingress found an unintended direct path", side)
			}
		}
	}
	t.Log("ingress and publisher used TCP/TLS relays while both routers dropped real UDP attempts")
}

// withholding each carrier in turn proves traffic uses the surviving and then
// restored relay. neither direct UDP nor the other relay can mask restoration.
func ingressNATRelayRecovery(t *testing.T, ctx context.Context, network *connectorNATNetwork, exchange func()) {
	t.Helper()
	for _, action := range []string{"relay-a-only", "relay-b-only", "relay-a-only"} {
		network.apply(t, ctx, action)
		for range 3 {
			exchange()
		}
		connectorNATWaitPath(t, ctx, false, exchange)
	}
	network.apply(t, ctx, "startup-block")
	exchange()
	t.Log("original public visitor carried bytes through relay A, relay B, and restored relay A")
}
