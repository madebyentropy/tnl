package daemon

import (
	"context"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// the harness selects this composition through the existing explicitly gated
// NAT component test. public admission, visitor TLS and peer delivery are real.
func runIngressNATClient(t *testing.T, ctx context.Context, scenario connectorNATScenario) {
	var network connectorNATNetwork
	// public publication needs a registered ingress before it can become ready.
	f, runtime, opened, routing := startIngressNATRuntime(t, ctx, scenario)
	var service controlv1.Service
	connectorNATAwait(t, ctx, "publisher.ready", &service)
	if scenario.Exercise == "regional" {
		runRegionalNAT(t, ctx, scenario, service, runtime, opened, routing, &network)
		return
	}
	// no peer exists before the first public visitor. the harness can now
	// service fault requests after observing publication readiness.
	network.apply(t, ctx, "startup-block")
	if scenario.Fault == "postgres" {
		runIngressNATPostgres(t, ctx, f, runtime, service, &network, opened)
		return
	}
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	visitor, err := openPublicUpgrade(ctx, dial, connectorNATTLS(t), service.Endpoint.Hostname, "/0")
	if err != nil {
		t.Fatal("NAT public HTTP upgrade", err)
	}
	defer visitor.connection.Close()
	sequence := 0
	exchange := func() {
		t.Helper()
		message := scenario.message(t, sequence)
		if err := visitor.echo(message); err != nil {
			t.Fatal(err)
		}
		ingressNATRequireRetainedPeer(t, runtime)
		sequence++
	}
	exchange()
	ingressNATRequireAdmission(t, ctx, opened)
	var source string
	connectorNATAwait(t, ctx, "ingress.source", &source)
	if source != "192.0.2.44" {
		t.Fatal("publisher did not preserve the ingress-admitted visitor source", source)
	}
	for _, side := range []string{"connector", "publisher"} {
		var observation connectorNATObservation
		connectorNATAwait(t, ctx, side+".connectivity", &observation)
		for _, state := range observation.States {
			if state == "direct" {
				t.Fatal("first public exchange bypassed kernel-blocked direct UDP", side)
			}
		}
	}
	network.apply(t, ctx, "relay-restore")
	if !scenario.Direct {
		connectorNATWaitPath(t, ctx, false, exchange)
		ingressNATRequireWSS(t, ctx, &network)
		ingressNATRelayRecovery(t, ctx, &network, exchange)
		return
	}
	// default auto may keep an equally healthy relay. make the available direct
	// path measurably better, without overriding the runtime's default mode.
	connectorNATRestoreDirect(t, ctx, scenario, &network, exchange)
	connectorNATDirectOnly(t, ctx, scenario, &network, exchange)
	if scenario.Quality != "" {
		connectorNATQuality(t, ctx, scenario, &network, exchange)
	}
	switch scenario.Fault {
	case "mapping":
		before := connectorNATDirectVisits(t)
		network.apply(t, ctx, "mapping")
		exchange()
		connectorNATRestoreDirect(t, ctx, scenario, &network, exchange, before)
		connectorNATDirectOnly(t, ctx, scenario, &network, exchange)
	case "relay-recovery":
		ingressNATRelayRecovery(t, ctx, &network, exchange)
	default:
		if scenario.Exercise != "" {
			network.exercise(t, ctx, scenario, exchange)
			break
		}
		network.apply(t, ctx, "block")
		exchange()
		connectorNATWaitPath(t, ctx, false, exchange)
		network.apply(t, ctx, "restore")
		connectorNATRestoreDirect(t, ctx, scenario, &network, exchange)
		connectorNATDirectOnly(t, ctx, scenario, &network, exchange)
	}
	network.apply(t, ctx, "startup-block")
	exchange()
	connectorNATWaitPath(t, ctx, false, exchange)
	t.Logf("ingress retained verified visitor TLS and one HTTP upgrade across %d ordered exchanges", sequence)
}
