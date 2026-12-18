package state

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestIntegrationDeploymentPublisherHealthRuntimeReplacement(t *testing.T) {
	for _, ordering := range []string{"equal", "reversed", "heartbeat-first", "push-first"} {
		t.Run(ordering, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "deployment_health_"+ordering)
			r := appliedProjectRequest(t, d, now)
			r.Configuration.Settings = &DeploymentSettings{}
			r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "http://localhost:3000"}
			r = selectedProjectRequest(r, "remote")
			host := pairPublicationHost(t, d, &r)
			project, err := d.PushEnvironment(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			leases := registerCertificatePlanRelays(t, d, now)
			f := deploymentPublicationFixture{d: d, now: now}
			access := host.access(t, d, r, false)
			id := project.Services[0].ServiceID
			first := startDeploymentServiceRun(t, f, access, id, "first")
			readyDeploymentServiceRun(t, d, first, leases, now)
			heartbeatAt := now
			if ordering == "reversed" {
				heartbeatAt = now.Add(time.Second)
			}
			heartbeat := func(ctx context.Context) error {
				_, err := d.HeartbeatServiceRun(ctx, id, first.run.RunID, first.run.Token, heartbeatAt, ServiceRunHealth{Healthy: true, StreamCapacity: 64})
				return err
			}
			status := func(want string) {
				t.Helper()
				s, err := d.GetProjectConfiguration(t.Context(), r.TeamID, r.ProjectKey, r.ActorID, "remote")
				if err != nil || s.AssignmentID != project.AssignmentID || len(s.Publishers) != 1 || s.Publishers[0].State != want {
					t.Fatalf("health want %s: %+v %v", want, s.Publishers, err)
				}
			}
			status("ready")
			r.ExpectedRevision = project.Revision
			r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "http://localhost:4000"}
			push := func(ctx context.Context) error {
				_, err := d.PushEnvironment(ctx, r)
				return err
			}
			if ordering == "equal" || ordering == "reversed" {
				if err := heartbeat(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := push(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				gate, err := d.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackTestTransaction(t, gate)
				// hold the run after the first operation locks the service.
				// a target change and a heartbeat must serialize in either order.
				firstOp, secondOp := push, heartbeat
				if ordering == "heartbeat-first" {
					firstOp, secondOp = heartbeat, push
				}
				if _, err := gate.Exec(ctx, `SELECT id FROM control.service_runs WHERE id=$1 FOR UPDATE`, first.run.RunID); err != nil {
					t.Fatal(err)
				}
				workers := newIntegrationWorkers(t, cancel)
				defer workers.stop()
				one, two := make(chan error, 1), make(chan error, 1)
				workers.Go(func() { one <- firstOp(ctx) })
				pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), one)
				workers.Go(func() { two <- secondOp(ctx) })
				waitForPostgresBlock(t, ctx, d, pid, two)
				if err := gate.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := awaitIntegrationResult(t, ctx, one); err != nil {
					t.Fatal(err)
				}
				err = awaitIntegrationResult(t, ctx, two)
				if ordering == "push-first" {
					if !errors.Is(err, ErrServiceAccess) {
						t.Fatal("old heartbeat escaped replacement", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			status("stopped")
			if err := heartbeat(t.Context()); !errors.Is(err, ErrServiceAccess) {
				t.Fatal("retired run restored health", err)
			}
			replacement := startDeploymentServiceRun(t, f, access, id, "replacement")
			status("preparing")
			readyDeploymentServiceRun(t, d, replacement, leases, now)
			status("ready")
			retry, err := d.StartServiceRun(t.Context(), id, replacement.run.RunID, replacement.run.RunNumber, access.PublisherIdentity, now)
			if err != nil || retry.RunID != replacement.run.RunID {
				t.Fatal("lost start reply replaced the new run", err)
			}
			status("ready")
		})
	}
}
