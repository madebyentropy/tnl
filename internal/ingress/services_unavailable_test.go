package ingress

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

func TestServiceRoutingRelayLossRetainsOnlyCurrentRunAuthority(t *testing.T) {
	for _, ending := range []string{"recovery", "withdrawn", "expired", "terminal"} {
		t.Run(ending, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lease, snapshot := serviceRoutingFixture(t)
				routing := NewServiceRouting()
				defer routing.Close()
				if err := routing.apply(time.Now(), lease, snapshot); err != nil {
					t.Fatal(err)
				}
				route := routing.lookup("route.example", 443, lease, time.Now())[0]
				var closed atomic.Int32
				release, err := routing.bind(route, netip.MustParseAddr("192.0.2.4"), func() { closed.Add(1) })
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				time.Sleep(time.Second)
				unavailable := ingressv1.IngressServiceRunState(snapshot.Runs[0])
				unavailable.ConnectedRelays = nil
				snapshot.Runs = nil
				snapshot.UnavailableRuns = &[]ingressv1.IngressServiceRunState{unavailable}
				snapshot.ObservedAt = time.Now()
				if err := routing.apply(time.Now(), lease, snapshot); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if closed.Load() != 0 || len(routing.lookup("route.example", 443, lease, time.Now())) != 0 {
					t.Fatal("relay loss closed existing visitors or admitted new ones")
				}
				state, err := routing.PeerState(t.Context(), route.run.ServiceRunId, lease.IngressRunId)
				if err != nil || len(state.Relays) != 0 || state.RunID != route.run.ServiceRunId || !state.Until.After(time.Now()) {
					t.Fatal("lost current peer authority during relay outage", err)
				}
				// unrelated terminal reconciliation must retain relay-less runs.
				if !routing.retireTerminal(lease, nil) {
					t.Fatal("terminal reconciliation failed")
				}
				synctest.Wait()
				if closed.Load() != 0 {
					t.Fatal("terminal reconciliation discarded unavailable run authority")
				}
				time.Sleep(time.Second)
				switch ending {
				case "expired":
					time.Sleep(time.Until(state.Until))
				case "terminal":
					routing.retireTerminal(lease, []ingressv1.ServiceRunReference{{
						ServiceId: route.run.ServiceId, ServiceRunId: route.run.ServiceRunId, RunNumber: route.run.RunNumber,
					}})
				case "withdrawn", "recovery":
					snapshot.ObservedAt = time.Now()
					snapshot.UnavailableRuns = nil
					if ending == "recovery" {
						snapshot.Runs = []ingressv1.IngressServiceRun{route.run}
						snapshot.Runs[0].SourceKey, snapshot.Runs[0].SourceAuthority = unavailable.SourceKey, unavailable.SourceAuthority
					}
					if err := routing.apply(time.Now(), lease, snapshot); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				if ending == "recovery" {
					if closed.Load() != 0 || len(routing.lookup("route.example", 443, lease, time.Now())) != 1 {
						t.Fatal("recovery replaced the visitor or failed to restore admission")
					}
				} else if closed.Load() != 1 {
					t.Fatal("visitor survived withdrawn or expired authority")
				}
			})
		})
	}
}

func TestServiceRoutingRejectsMixedAvailabilityAndForeignAuthority(t *testing.T) {
	for _, change := range []string{"duplicate", "ready-without-relay", "unavailable-with-relay", "foreign-authority"} {
		t.Run(change, func(t *testing.T) {
			lease, snapshot := serviceRoutingFixture(t)
			run := ingressv1.IngressServiceRunState(snapshot.Runs[0])
			switch change {
			case "duplicate":
				run.ConnectedRelays = nil
				snapshot.UnavailableRuns = &[]ingressv1.IngressServiceRunState{run}
			case "ready-without-relay":
				snapshot.Runs[0].ConnectedRelays = nil
			case "unavailable-with-relay":
				snapshot.Runs = nil
				snapshot.UnavailableRuns = &[]ingressv1.IngressServiceRunState{run}
			case "foreign-authority":
				run.RunNumber++
				run.ConnectedRelays = nil
				snapshot.Runs = nil
				snapshot.UnavailableRuns = &[]ingressv1.IngressServiceRunState{run}
			}
			routing := NewServiceRouting()
			defer routing.Close()
			if err := routing.apply(time.Now(), lease, snapshot); err == nil {
				t.Fatal("invalid snapshot granted run authority")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := routing.PeerState(ctx, run.ServiceRunId, lease.IngressRunId); err == nil {
				t.Fatal("rejected state remained available")
			}
		})
	}
}
