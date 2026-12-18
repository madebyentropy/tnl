package deployment_test

import (
	"context"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/testutil/deploymentdiscovery"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestSignedCloudAssignmentProductionCallbackAndTargetTLS(t *testing.T) {
	for _, installed := range []bool{false, true} {
		name := "foreground"
		if installed {
			name = "installed"
		}
		t.Run(name, func(t *testing.T) {
			fixture := deploymentdiscovery.New(t)
			// keep this publication at the observed boundary until cancellation,
			// rather than allowing the deployment to retry while the target records TLS.
			fixture.HoldPublication.Store(true)
			metrics := observability.New("publisher")
			defer metrics.Shutdown(context.Background())
			ctx, cancel := context.WithCancel(observability.WithMetrics(t.Context(), metrics))
			defer cancel()
			done := make(chan struct{})
			var result error
			var serve func(context.Context) error
			if installed {
				engine := fixture.Installed(t)
				serve = engine.Serve
			} else {
				serve = fixture.Runtime(t).Serve
			}
			go func() { defer close(done); result = serve(ctx) }()
			defer func() { cancel(); <-done }()
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			select {
			case heartbeat := <-fixture.Heartbeat:
				if !heartbeat.Healthy {
					t.Fatalf("assigned EKS CA/SNI did not reach native target TLS preflight: healthy=%t handshakes=%d", heartbeat.Healthy, fixture.TargetHandshakes.Load())
				}
			case <-done:
				t.Fatal("deployment exited before target preparation", result)
			case <-deadline.C:
				t.Fatal("signed assignment did not reach production callback and verified target")
			}
			// the client can finish TLS before the server records its handshake.
			// join that observation inside the same preparation budget.
			select {
			case <-fixture.TargetHandshake:
				if fixture.TargetHandshakes.Load() == 0 {
					t.Fatal("assigned EKS CA/SNI did not reach native target TLS preflight")
				}
			case <-deadline.C:
				t.Fatal("target did not record the verified TLS handshake")
			}
			cancel()
			select {
			case <-done:
				if result != nil {
					t.Fatal(result)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("deployment workers did not join")
			}
			if fixture.Requests.Load() != 1 || fixture.Registrations.Load() != 1 || fixture.Closes.Load() != 1 {
				t.Fatalf("wrong shared discovery or lifecycle boundary: discovery=%d registration=%d close=%d", fixture.Requests.Load(), fixture.Registrations.Load(), fixture.Closes.Load())
			}
			families, err := metrics.Gather()
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, family := range families {
				if family.GetName() != "tnl_target_discovery_duration_seconds" {
					continue
				}
				for _, point := range family.Metric {
					for _, label := range point.Label {
						if label.GetName() == "tnl_service_protocol" && label.GetValue() == "kubernetes" {
							found = true
						}
						if label.GetName() == "tnl_target_resource_id" || label.GetName() == "tnl_target_resource_arn" {
							t.Fatal("resource identity escaped the telemetry budget")
						}
					}
				}
			}
			if !found {
				t.Fatal("Kubernetes discovery protocol was rejected by the telemetry budget")
			}
		})
	}
}

func TestCloudAssignmentRejectsSavedServiceDriftBeforeAWS(t *testing.T) {
	for _, name := range []string{"protocol", "trust-revision", "service", "team", "disabled", "mixed-target", "mixed-trust", "target-security", "empty-selector", "wrong-provider-protocol"} {
		t.Run(name, func(t *testing.T) {
			fixture := deploymentdiscovery.New(t)
			assignment := fixture.Assignment()
			switch name {
			case "protocol":
				fixture.ChangeService(func(s *controlv1.Service) { s.Protocol = controlv1.ServiceProtocol("postgres") })
			case "trust-revision":
				fixture.ChangeService(func(s *controlv1.Service) { s.TrustRevision++ })
			case "service":
				fixture.ChangeService(func(s *controlv1.Service) { s.Id = "another-service" })
			case "team":
				fixture.ChangeService(func(s *controlv1.Service) { s.TeamId = "another-team" })
			case "disabled":
				fixture.ChangeService(func(s *controlv1.Service) { s.Enabled = false })
			case "mixed-target":
				assignment.Configuration.Target = "unapproved.example:443"
			case "mixed-trust":
				assignment.Configuration.TargetTls = &controlv1.ProjectTargetTLS{Hostname: "unapproved.example"}
			case "target-security":
				assignment.Configuration.TargetSecurity = &controlv1.TargetSecurity{AllowClassicalTls: true}
			case "empty-selector":
				assignment.Configuration.TargetDiscovery.Instance = new("")
			case "wrong-provider-protocol":
				assignment.Configuration.TargetDiscovery.Type = controlv1.Rds
			}
			fixture.SetAssignment(assignment)
			r := fixture.Runtime(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var rejected error
			r.PublicationFailed = func(_ string, err error) {
				rejected = err
				cancel()
			}
			if err := r.Serve(ctx); err != nil || rejected == nil {
				t.Fatal("expected a failed assignment on a live publisher", err, rejected)
			}
			if fixture.Requests.Load() != 0 || fixture.TargetHandshakes.Load() != 0 {
				t.Fatal("mismatched assignment consulted AWS or the target")
			}
		})
	}
}

func TestCloudAssignmentChangedDescriptorPreparesIndependentPin(t *testing.T) {
	deploymentdiscovery.RunSimulated(t, testCloudAssignmentChangedDescriptor)
}

func testCloudAssignmentChangedDescriptor(t *testing.T, fixture *deploymentdiscovery.Fixture) {
	fixture.HoldCertificate.Store(true)
	r := fixture.Runtime(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// let the real assignment watch pick up the new selector. both workers
	// use the same process and resolver, with independent target pins.
	attempts := 0
	r.PublicationFailed = func(_ string, err error) {
		attempts++
		select {
		case health := <-fixture.Heartbeat:
			if !health.Healthy {
				t.Error("new assignment inherited the previous target's pin")
			}
		default:
			t.Error("new assignment failed before target preflight", err)
		}
		if attempts == 1 {
			assignment := fixture.Assignment()
			assignment.Configuration.TargetDiscovery.Cluster = new("replacement")
			fixture.SetAssignment(assignment)
		} else {
			cancel()
		}
	}
	if err := r.Serve(ctx); err != nil || attempts != 2 || fixture.Registrations.Load() != 1 || fixture.Requests.Load() != 2 || fixture.Closes.Load() != 2 {
		t.Fatal("a replaced descriptor silently reused the previous preparation", attempts, err)
	}
}
