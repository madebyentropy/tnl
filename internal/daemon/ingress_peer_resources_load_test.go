package daemon

import (
	"context"
	"flag"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/runtimeprobe"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

var ingressResourceVisitors = flag.Int("tnl-ingress-resource-visitors", 96, "retained public visitors to measure")

func TestLoadIngressPeerResources(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	if *ingressResourceVisitors < 1 || *ingressResourceVisitors > 128 {
		t.Fatal("resource workload requires 1–128 visitors within this fixture's relay capacity")
	}
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			target := newPublicUpgradeTarget(t)
			baseline := runtimeprobe.Read()
			f, service, ingress, _, _ := ingressPeerFixture(t, pathselection.Auto, controlv1.ServiceProtocolHTTP, target.address(), func(f *privateSeparatedFixture) {
				f.publisherTCPOnly = transport == "wss"
			})
			report := func(stage string, sample runtimeprobe.Sample) {
				t.Logf("runtime=%s/%s transport=%s stage=%s visitors=%d peers=%d relay_connections=%d live_heap_bytes=%d stack_bytes=%d allocated_bytes=%d goroutines=%d",
					runtime.GOOS, runtime.GOARCH, transport, stage, target.active.Load(), ingress.forwarder.PeerSnapshot().Peers, ingress.forwarder.PoolSnapshot().RelayConnections,
					int64(sample.Heap)-int64(baseline.Heap), int64(sample.Stack)-int64(baseline.Stack),
					sample.Allocated-baseline.Allocated, sample.Goroutines-baseline.Goroutines)
			}
			report("serving", runtimeprobe.Read())
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			dial := workloadPublicEndpointDialer(t, ingress.server, 443)
			visitors := make([]publicUpgradeVisitor, 0, *ingressResourceVisitors)
			defer func() {
				for _, visitor := range visitors {
					_ = visitor.connection.Close()
				}
			}()
			for index := range *ingressResourceVisitors {
				visitor, err := openPublicUpgrade(ctx, dial, f.visitorRoots, service.Endpoint.Hostname, fmt.Sprintf("/%d", index))
				if err != nil {
					t.Fatal(err)
				}
				visitors = append(visitors, visitor)
				if err := visitor.echo(fmt.Sprintf("resource-visitor-%d\n", index)); err != nil {
					t.Fatal("target echo failed", err)
				}
				if index == 0 {
					report("first-visitor", runtimeprobe.Read())
				}
			}
			if target.active.Load() != int32(len(visitors)) {
				t.Fatal("resource sample lost retained target sockets", target.active.Load())
			}
			report("idle-visitors", runtimeprobe.Read())
			for _, visitor := range visitors {
				_ = visitor.connection.Close()
			}
			privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
				return target.active.Load() == 0 && ingress.forwarder.PeerSnapshot().Visitors == 0, nil
			})
			report("visitors-joined", runtimeprobe.Read())
			t.Log("includes native control, ingress, two relays, publisher, visitor TLS, target sockets and fixture workers; excludes PostgreSQL, kernel buffers and JavaScript-host memory")
		})
	}
}
