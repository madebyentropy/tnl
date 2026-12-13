package daemon

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationIngressPeerRetainsVisitorDuringLastRelayDrain(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	target := newPublicUpgradeTarget(t)
	var publisher atomic.Pointer[publisherservice.RunStatus]
	f, service, runtime, _, _ := ingressPeerFixture(t, pathselection.Auto, controlv1.ServiceProtocolHTTP, target.address(), func(f *privateSeparatedFixture) {
		f.publisherTCPOnly = true
		f.publisherReadiness = func(status publisherservice.RunStatus) { publisher.Store(&status) }
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	visitor, err := openPublicUpgrade(ctx, workloadPublicEndpointDialer(t, runtime.server, 443), f.visitorRoots, service.Endpoint.Hostname, "/0")
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.connection.Close()
	privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
		return runtime.forwarder.PeerSnapshot().HealthyCarriers == 2, nil
	})
	if err := visitor.echo("before drain\n"); err != nil {
		t.Fatal(err)
	}
	_ = stopRebindingRelay(t, f, "private-relay-1")
	privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
		return runtime.forwarder.PeerSnapshot().HealthyCarriers == 1, nil
	})
	survivor := f.relayProcesses["private-relay-0"].process.relays[0]
	started := time.Now()
	until := started.Add(10 * time.Second)
	if err := survivor.controller.Drain(ctx, until); err != nil {
		t.Fatal(err)
	}
	// require a later routing observation and more than one carrier-watch
	// interval. the omitted relay still owns this established visitor's grace.
	privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
		return runtime.server.RoutingObservedAt().After(started.Add(1500 * time.Millisecond)), nil
	})
	if !time.Now().Before(until) {
		t.Fatal("fixture consumed the relay's drain grace")
	}
	if err := visitor.echo("same visitor during last relay drain\n"); err != nil {
		t.Fatal("drain interrupted established public delivery", err)
	}
	if target.requests.Load() != 1 {
		t.Fatal("drain reconnected or replayed the application request", target.requests.Load())
	}
	_ = visitor.connection.Close()
	// join the externally started relay drain before canceling the publisher
	// fixture, which otherwise starts a competing publisher-drain handshake.
	privateWait(t, 13*time.Second, func(context.Context) (bool, error) {
		connections, _ := survivor.serviceRegistry.Load()
		status := publisher.Load()
		return connections == 0 && status != nil && status.Connected == [2]bool{}, nil
	})
}
