package state

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentEnrollmentDoesNotLockCredentialPublications(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, now := f.d, f.now
	publishRunPrerequisitesInDatabase(t, d, now, nil)
	_, _, access := f.approve(t, map[string][]string{"manage": {"db"}, "connect": {"web"}})
	web := f.host.access(t, d, f.project, true)
	publication := startDeploymentServiceRun(t, f, web, f.production.Services["web"].ID, "enrollment-independent")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	held, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, held)
	if err := lockServiceOwner(ctx, held, publication.service.ID); err != nil {
		t.Fatal(err)
	}
	// model ordinary non-key service work. audit's foreign-key check can share
	// this protection; the old inventory-wide FOR UPDATE could not.
	if _, err := held.Exec(ctx, `SELECT id FROM control.services WHERE id=$1 FOR NO KEY UPDATE`, publication.service.ID); err != nil {
		t.Fatal(err)
	}
	call, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	proof, key := testPublisherProof(t, f.host.installation, f.host.integration.ID, "independent-process", now)
	process, err := d.RegisterIntegrationPublisher(call, proof, now)
	if err != nil || len(process.Assignments) != 2 || process.Assignments[0].EnvironmentID != f.production.ID {
		t.Fatal("registration waited on an unrelated app or lost its environments", err)
	}
	socket := integrationPublisherAccess(t, d, process, 0, key, now)
	env, err := d.AssignedEnvironment(call, socket.Token, now)
	if err != nil || len(env.Services) != 1 || env.Services[0].ServiceID != f.production.Services["db"].ID || env.Services[0].Configuration.Protocol != "postgres" {
		t.Fatal("shared registration lost its socket binding", err)
	}
	visible, err := d.GetDeployment(call, f.scope(access), f.production.ID)
	if err != nil || len(visible.Services) != 1 || visible.Services["db"].ID != f.production.Services["db"].ID {
		t.Fatal("connection approval became management authority", err)
	}
	if _, err := d.AssignedEnvironment(call, access.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("management credential acquired publisher authority", err)
	}
}

func TestIntegrationDeploymentEnrollmentRechecksCredentialAfterAuditWait(t *testing.T) {
	for _, boundary := range []string{"token", "grant"} {
		t.Run(boundary, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "enrollment_audit_"+boundary)
			_, scope := stagedEnvironments(t, d, now)
			request, private := managementRegistration(t, scope, now)
			credential, err := d.RegisterDeploymentCredential(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			at := now
			if boundary == "grant" {
				at = credential.ExpiresAt.Add(-time.Second)
			}
			access := managementAccess(t, d, credential, private, at)
			if boundary == "token" {
				at = access.Until.Add(-time.Second)
			}
			scope.ActorID, scope.AccessToken = "", access.Token
			setup := CreateDeploymentRequest{DeploymentScope: scope, Name: "queued", IdempotencyKey: "new-environment",
				Targets: map[string]DeploymentTarget{"db": {Address: "db.internal:5432"}}, Now: at}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var before int
			if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.service_audit_events WHERE team_id=$1`, setup.TeamID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate, auditWriteOwner{TeamID: text(setup.TeamID)}); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				_, err := d.CreateDeployment(ctx, setup)
				done <- err
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			// cross the fixed authority deadline only after observing audit's wait.
			timer := time.NewTimer(1100 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("audit publication extended management authority", err)
			}
			var created, after int
			if err := d.pool.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM control.deployments WHERE team_id=$1 AND name=$2),
				(SELECT count(*) FROM control.service_audit_events WHERE team_id=$1)`, setup.TeamID, setup.Name).
				Scan(&created, &after); err != nil || created != 0 || after != before {
				t.Fatal("expired manager committed state or its audit", created, before, after, err)
			}
		})
	}
}

func TestIntegrationDeploymentEnrollmentKeepsProjectSharedWhileWaiting(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, now, project := f.d, f.now, f.project
	proof, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "waiting", now)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	held, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, held)
	q := controlstatedb.New(held)
	if _, err := q.LockLocalTeamForSession(ctx, project.TeamID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ObserveAppliedProject(ctx, controlstatedb.ObserveAppliedProjectParams{TeamID: project.TeamID, ProjectKey: project.ProjectKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := held.Exec(ctx, `SELECT id FROM control.integration_assignments
		WHERE environment_id=$1 AND revoked_at IS NULL FOR UPDATE`, f.production.ID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	workers.Go(func() {
		_, err := d.RegisterIntegrationPublisher(ctx, proof, now)
		done <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(held.Conn().PgConn().PID()), done)
	// a registration waiting for one assignment must not exclude a read
	// of another environment in the same project.
	read, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	scope := DeploymentScope{TeamID: project.TeamID, ProjectKey: project.ProjectKey, ActorID: project.ActorID}
	got, err := d.GetDeployment(read, scope, "staging")
	if err != nil || got.ID != f.staging.ID {
		t.Fatal("queued registration excluded another environment's reader", err)
	}
	if err := held.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); err != nil {
		t.Fatal("registration failed after the assignment lock was released", err)
	}
}

func TestIntegrationDeploymentEnrollmentWaitsForExclusiveAuthority(t *testing.T) {
	for _, completion := range []string{"commit", "rollback"} {
		t.Run(completion, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "enrollment_authority_"+completion)
			project, scope := stagedEnvironments(t, d, now)
			request := CreateDeploymentRequest{DeploymentScope: scope, Name: "queued", IdempotencyKey: "new-environment",
				Targets: map[string]DeploymentTarget{"db": {Address: "db.internal:5432"}}, Now: now}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			// this is also the parent guard taken by the previous enrollment
			// writer. new shared readers must join its queue, not bypass it.
			if _, err := controlstatedb.New(gate).LockLocalTeamForMutation(ctx, project.TeamID); err != nil {
				t.Fatal(err)
			}
			if _, err := gate.Exec(ctx, `UPDATE control.identities SET disabled_at=$2 WHERE id=$1`, project.ActorID, now); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				_, err := d.CreateDeployment(ctx, request)
				done <- err
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			if completion == "commit" {
				err = gate.Commit(ctx)
			} else {
				err = gate.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = awaitIntegrationResult(t, ctx, done)
			want := 1
			if completion == "commit" {
				want = 0
				if !errors.Is(err, ErrServiceAccess) {
					t.Fatal("environment creation bypassed committed authority revocation", err)
				}
			} else if err != nil {
				t.Fatal("rolled-back authority change denied environment creation", err)
			}
			var count int
			if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployments
				WHERE create_idempotency_key=$1`, request.IdempotencyKey).Scan(&count); err != nil || count != want {
				t.Fatal("environment creation lost the authority transaction outcome", count, want, err)
			}
		})
	}
}
