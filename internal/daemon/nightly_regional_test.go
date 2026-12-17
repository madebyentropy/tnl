package daemon

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/ingress"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const (
	regionWest = "aws:us-west-2"
	regionEast = "aws:us-east-1"
)

func openRegionalVisitor(t *testing.T, ctx context.Context, runtime *ingressRuntime, opened <-chan privateObservation, service controlv1.Service, path string) (publicUpgradeVisitor, privateObservation) {
	t.Helper()
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	visitor, err := openPublicUpgrade(ctx, dial, connectorNATTLS(t), service.Endpoint.Hostname, path)
	if err != nil {
		t.Fatal("regional admission", path, err)
	}
	t.Cleanup(func() { _ = visitor.connection.Close() })
	if err := visitor.echo("open " + path + "\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case admission := <-opened:
		if admission.header.Peer == nil || admission.header.PublicService == nil || admission.header.PublicService.IngressRunID != runtime.processRunID {
			t.Fatal("missing current ingress admission", path)
		}
		return visitor, admission
	case <-time.After(5 * time.Second):
		t.Fatal("missing admission", path)
	}
	return publicUpgradeVisitor{}, privateObservation{}
}

// a fresh visitor can select either relay. check the full routing observation
// as well so selecting B can't hide a stale A after the partition.
func requireRegionalRepair(t *testing.T, ctx context.Context, runtime *ingressRuntime, routing *ingress.ServiceRouting, original privateObservation) string {
	t.Helper()
	var replacement string
	connectorNATAwait(t, ctx, "relay-a.current", &replacement)
	privateWait(t, 25*time.Second, func(ctx context.Context) (bool, error) {
		if runtime.forwarder.ServiceRunPeerSnapshot(original.header.ServiceRunID).HealthyCarriers != 2 {
			return false, nil
		}
		state, err := routing.PeerState(ctx, original.header.ServiceRunID, runtime.processRunID)
		if err != nil {
			return false, err
		}
		for _, relay := range state.Relays {
			if relay.RelayServiceId == "relay-a" {
				return relay.RelayRunId == replacement, nil
			}
		}
		return false, nil
	})
	return replacement
}

func runRegionalIngressA(t *testing.T, ctx context.Context, scenario connectorNATScenario) {
	_, runtime, opened, routing := startIngressNATRuntime(t, ctx, scenario)
	var service controlv1.Service
	connectorNATAwait(t, ctx, "publisher.ready", &service)
	visitor, original := openRegionalVisitor(t, ctx, runtime, opened, service, "/10")
	defer visitor.connection.Close()
	connectorNATWrite(t, "ingress-a.ready", true)
	replacement := requireRegionalRepair(t, ctx, runtime, routing, original)
	if err := visitor.echo("retained after partition\n"); err != nil {
		t.Fatal(err)
	}
	fresh, admission := openRegionalVisitor(t, ctx, runtime, opened, service, "/11")
	defer fresh.connection.Close()
	if admission.header.RelayServiceID == "relay-a" && admission.header.RelayRunID != replacement {
		t.Fatal("restored region admitted a visitor on the retired relay run")
	}
	connectorNATWrite(t, "ingress-a.recovered", true)
	<-ctx.Done()
}

func runRegionalNAT(t *testing.T, ctx context.Context, scenario connectorNATScenario, service controlv1.Service, runtime *ingressRuntime, opened <-chan privateObservation, routing *ingress.ServiceRouting, n *connectorNATNetwork) {
	n.apply(t, ctx, "startup-block")
	retained, original := openRegionalVisitor(t, ctx, runtime, opened, service, "/0")
	defer retained.connection.Close()
	sequence := 0
	check := func() {
		sequence++
		if err := retained.echo(fmt.Sprintf("east-%08d\n", sequence)); err != nil {
			t.Fatal("retained regional visitor", err)
		}
	}
	carriers := func(count int64) {
		privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
			return runtime.forwarder.PeerSnapshot().HealthyCarriers == count, nil
		})
	}
	carriers(2)
	n.apply(t, ctx, "relay-restore")
	connectorNATRestoreDirect(t, ctx, scenario, n, check)
	n.apply(t, ctx, "direct-only")
	n.progress(t, ctx, "both-relays-cut", 6*time.Second, check)
	connectorNATDirectOnly(t, ctx, scenario, n, check)
	n.requireDrops(t, ctx, "control-cut", 12*time.Second, check)
	n.apply(t, ctx, "regional-clear")
	restored := time.Now()
	privateWait(t, 15*time.Second, func(context.Context) (bool, error) {
		return runtime.server.RoutingObservedAt().After(restored), nil
	})
	n.apply(t, ctx, "startup-block")
	connectorNATWaitPath(t, ctx, false, check)
	for _, action := range []string{"publisher-cut", "ingress-cut"} {
		n.requireDrops(t, ctx, action, 6*time.Second, check)
		n.apply(t, ctx, "regional-clear")
		carriers(2)
	}
	n.apply(t, ctx, "ingress-a-start")
	n.apply(t, ctx, "region-a-down")
	n.progress(t, ctx, "region-a-down", 5*time.Second, check)
	carriers(1)
	fresh, surviving := openRegionalVisitor(t, ctx, runtime, opened, service, "/1")
	defer fresh.connection.Close()
	if surviving.header.RelayServiceID != "relay-b" {
		t.Fatal("regional outage admitted a visitor through the absent relay")
	}
	n.apply(t, ctx, "region-a-up")
	current := requireRegionalRepair(t, ctx, runtime, routing, original)
	n.requireDrops(t, ctx, "relay-a-only", 5*time.Second, check)
	if err := fresh.echo("survived restoration\n"); err != nil {
		t.Fatal(err)
	}
	n.apply(t, ctx, "relay-restore")
	var drops uint64
	connectorNATAwait(t, ctx, "relay-a.restart", &drops)
	connectorNATWrite(t, "regional.json", map[string]any{"ingress_a_drops": drops, "surviving_relay": surviving.header.RelayServiceID, "replacement_run": current})
}
