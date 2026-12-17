package ingress

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

type activationControl struct {
	PublicServiceControl
	requests []ingressv1.HTTPActivationRequest
	err      error
	draining bool
}

func (c *activationControl) RequestHTTPActivation(_ context.Context, id string, request ingressv1.HTTPActivationRequest) (bool, error) {
	if id != request.Lease.IngressId {
		return false, ErrServiceAdmission
	}
	c.requests = append(c.requests, request)
	return c.draining, c.err
}

func TestColdHTTPUsesOnePendingBudget(t *testing.T) {
	for _, test := range []struct {
		name              string
		open, lease, want time.Duration
	}{
		{"configured pending timeout", 0, time.Minute, 30 * time.Second},
		{"shorter open timeout", 7 * time.Second, time.Minute, 7 * time.Second},
		{"shorter lease", 0, 18 * time.Second, 18 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config, base, _ := serviceSelectionConfig(t, 0, true)
				control := &activationControl{PublicServiceControl: base}
				config.Control = control
				config.OpenTimeout, config.Pending.Timeout = test.open, 30*time.Second
				lease := config.CurrentLease()
				lease.ServingUntil = time.Now().Add(test.lease)
				config.CurrentLease = func() ingressv1.IngressLease { return lease }
				server := serviceSelectionServer(t, config)
				snapshot, err := base.ReadIngressServices(t.Context(), lease.IngressId, ingressv1.IngressLeaseIdentity{
					IngressId: lease.IngressId, IngressRunId: lease.IngressRunId, IngressLeaseRevision: lease.IngressLeaseRevision,
				})
				if err != nil {
					t.Fatal(err)
				}
				snapshot.OnDemandHttp = new([]ingressv1.OnDemandHTTPService{{Target: ingressv1.HTTPActivationTarget{
					Hostname: "route.example", EndpointRevision: 1, ServiceId: base.service,
					AssignmentId: publicServiceTestID(t, opaqueid.IntegrationAssignmentPrefix),
				}}})
				start := time.Now()
				if err := server.services.apply(start, lease, snapshot); err != nil {
					t.Fatal(err)
				}
				err = rejectServiceSelection(t, t.Context(), server)
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != test.want || len(control.requests) != 1 {
					t.Fatal("cold activation ended after", time.Since(start), "requests", len(control.requests), err)
				}
			})
		})
	}
}

func TestHTTPActivationWaitsForMatchingRun(t *testing.T) {
	for _, mode := range []string{"anonymous", "restricted", "unknown", "denied", "changed IP policy", "reassigned", "withdrawn", "deadline", "dispatch failure", "draining", "previous VM draining", "lease replaced", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config, base, _ := serviceSelectionConfig(t, 1, mode == "anonymous")
				control := &activationControl{PublicServiceControl: base}
				config.Control = control
				config.Pending.SourceConnections = 1
				config.Pending.SourceBurst = 1
				config.Pending.SourceRate = 1
				lease := config.CurrentLease()
				server := serviceSelectionServer(t, config)
				identity := ingressv1.IngressLeaseIdentity{IngressId: lease.IngressId, IngressRunId: lease.IngressRunId, IngressLeaseRevision: lease.IngressLeaseRevision}
				target := ingressv1.HTTPActivationTarget{Hostname: "route.example", EndpointRevision: 1,
					ServiceId: base.service, AssignmentId: publicServiceTestID(t, opaqueid.IntegrationAssignmentPrefix)}
				entry := ingressv1.OnDemandHTTPService{Target: target, Ip: restorationIPPolicy(t, "192.0.2.0/24")}
				switch mode {
				case "unknown":
					entry.Target.Hostname = "other.example"
				case "denied":
					entry.Ip = restorationIPPolicy(t, "198.51.100.0/24")
				case "dispatch failure":
					control.err = errors.New("launcher unavailable")
				case "previous VM draining":
					control.draining = true
				case "draining":
					current := lease
					current.Draining = true
					server.config.CurrentLease = func() ingressv1.IngressLease { return current }
				}
				apply := func(ready bool) {
					t.Helper()
					snapshot, err := base.ReadIngressServices(t.Context(), lease.IngressId, identity)
					if err != nil {
						t.Fatal(err)
					}
					if !ready {
						snapshot.Runs = nil
					}
					if !ready || mode != "withdrawn" {
						snapshot.OnDemandHttp = new([]ingressv1.OnDemandHTTPService{entry})
					}
					if err := server.services.apply(time.Now(), lease, snapshot); err != nil {
						t.Fatal(err)
					}
				}
				apply(false)
				capacity := server.newServiceAdmission()
				defer capacity.close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var selected selectedServiceRun
				done := make(chan error, 1)
				go func() {
					var err error
					selected, err = selectCachedService(ctx, server, lease, capacity)
					done <- err
				}()
				synctest.Wait()
				if mode == "unknown" || mode == "denied" || mode == "draining" {
					if err := <-done; !errors.Is(err, ErrServiceAdmission) || len(control.requests) != 0 {
						t.Fatal("ineligible connection requested compute", err)
					}
					return
				}
				if len(control.requests) != 1 || control.requests[0] != (ingressv1.HTTPActivationRequest{Lease: identity, Target: target, ObservedSourceIp: "192.0.2.4"}) {
					t.Fatal("activation changed the lease, target or source")
				}
				switch mode {
				case "canceled":
					cancel()
					if err := <-done; !errors.Is(err, context.Canceled) {
						t.Fatal("pending visitor lost cancellation", err)
					}
				case "dispatch failure":
					if err := <-done; !errors.Is(err, control.err) {
						t.Fatal(err)
					}
				case "deadline":
					if err := <-done; !errors.Is(err, context.DeadlineExceeded) || !time.Now().Equal(capacity.deadline) {
						t.Fatal("activation changed the setup deadline", err)
					}
				default:
					other := server.newServiceAdmission()
					_, err := selectCachedService(t.Context(), server, lease, other)
					other.close()
					if !errors.Is(err, ErrServiceAdmission) || len(control.requests) != 1 {
						t.Fatal("pending source limit did not bound activation", err)
					}
					time.Sleep(time.Millisecond)
					apply(false)
					synctest.Wait()
					if len(control.requests) != 1 || len(done) != 0 {
						t.Fatal("intermediate refresh repeated or stopped activation")
					}
					time.Sleep(time.Millisecond)
					switch mode {
					case "previous VM draining":
						control.draining = false
						time.Sleep(time.Second)
						apply(false)
						synctest.Wait()
						if len(control.requests) != 2 || control.requests[0] != control.requests[1] || len(done) != 0 {
							t.Fatal("did not renew sibling demand after termination")
						}
						time.Sleep(time.Millisecond)
					case "lease replaced":
						current := lease
						current.IngressLeaseRevision++
						server.config.CurrentLease = func() ingressv1.IngressLease { return current }
					case "reassigned":
						entry.Target.AssignmentId = publicServiceTestID(t, opaqueid.IntegrationAssignmentPrefix)
					case "changed IP policy":
						entry.Ip = restorationIPPolicy(t, "198.51.100.0/24")
					}
					apply(true)
					err = <-done
					if mode == "anonymous" || mode == "restricted" || mode == "previous VM draining" {
						if err != nil || selected.runID != base.runs[0].ServiceRunId || selected.anonymous != (mode == "anonymous") ||
							(capacity.state == reservedCapacity) != selected.anonymous {
							t.Fatal("cold start changed run selection or visitor accounting", err)
						}
					} else if !errors.Is(err, ErrServiceAdmission) {
						t.Fatal("replacement routing admitted an old pending visitor", err)
					}
				}
				capacity.close()
				if pending, active := publicServiceAdmissionCounts(server); pending != 0 || active != 0 {
					t.Fatal("activation leaked capacity")
				}
				for _, budget := range server.traffic.pendingRuns {
					if budget.active != 0 {
						t.Fatal("activation retained a service slot")
					}
				}
				for _, source := range server.traffic.sources {
					if source.active != 0 {
						t.Fatal("activation retained a source slot")
					}
				}
			})
		})
	}
}
