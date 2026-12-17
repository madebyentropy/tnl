package state

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentEnrollmentDoesNotLockCredentialPublications(t *testing.T) {
	f := publicationEnvironments(t, false)
	d, now := f.d, f.now
	publishRunPrerequisitesInDatabase(t, d, now, nil)
	_, _, access := f.approve(t, map[string][]string{"manage": {"db"}, "connect": {"web"}})
	enrolled, err := testDeploymentPublisherEnrollment(d, t.Context(), f.project.TeamID, f.project.ProjectKey, "production", f.project.ActorID, 1, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	replica := enrollAppliedDeployment(t, d, f.project, enrolled, now)
	apps, err := d.GetDeploymentPublisherAppAssignments(t.Context(), replica.lease.AccessToken, now)
	if err != nil {
		t.Fatal(err)
	}
	web := deploymentAssignmentAccess(t, d, replica, appliedEndpointAssignment(t, apps, "web"), now)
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
	enrollment, err := d.CreateDeploymentPublisherEnrollment(call, CreateDeploymentPublisherEnrollmentRequest{
		DeploymentScope: f.scope(access), Selector: f.production.ID, Services: []string{"db"},
		IdempotencyKey: "independent-enrollment", MaxMembers: 1, Lifetime: time.Minute, Now: now,
	})
	if err != nil || len(enrollment.Services) != 1 || enrollment.Services["db"] != "postgres" {
		t.Fatal("creating an enrollment locked the management identity's unrelated publication", err)
	}
	scopes, err := controlstatedb.New(d.pool).ListDeploymentPublisherEnrollmentServices(ctx, enrollment.ID)
	if err != nil || len(scopes) != 1 || scopes[0].ServiceID != f.production.Services["db"].ID {
		t.Fatal("enrollment sharing authority lost its captured service binding", err)
	}
	if _, err := d.CreateDeploymentPublisherEnrollment(call, CreateDeploymentPublisherEnrollmentRequest{
		DeploymentScope: f.scope(access), Selector: f.production.ID, Services: []string{"web"},
		IdempotencyKey: "no-management-escalation", MaxMembers: 1, Lifetime: time.Minute, Now: now,
	}); err != ErrDeploymentAccess {
		t.Fatal("connection approval became management authority", err)
	}
}

func TestIntegrationDeploymentEnrollmentRechecksCredentialAfterAuditWait(t *testing.T) {
	for _, boundary := range []string{"token", "grant"} {
		t.Run(boundary, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "enrollment_audit_"+boundary)
			_, setup := deploymentPublisherRequest(t, d, now)
			request, private := managementRegistration(t, setup.DeploymentScope, now)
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
			setup.ActorID, setup.AccessToken, setup.Now = "", access.Token, at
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
				_, err := d.CreateDeploymentPublisherEnrollment(ctx, setup)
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
				t.Fatal("audit publication extended enrollment authority", err)
			}
			var enrollments, after int
			if err := d.pool.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM control.deployment_publisher_enrollments e
				 JOIN control.deployments d ON d.id=e.deployment_id WHERE d.team_id=$1),
				(SELECT count(*) FROM control.service_audit_events WHERE team_id=$1)`, setup.TeamID).
				Scan(&enrollments, &after); err != nil || enrollments != 0 || after != before {
				t.Fatal("expired enrollment committed state or its audit", enrollments, before, after, err)
			}
		})
	}
}

func TestIntegrationDeploymentEnrollmentKeepsProjectSharedWhileWaiting(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "enrollment_shared_project")
	project, request := deploymentPublisherRequest(t, d, now)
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
	deployment, err := q.LockDeployment(ctx, controlstatedb.LockDeploymentParams{TeamID: project.TeamID, ProjectKey: project.ProjectKey, Selector: request.Selector})
	if err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	workers.Go(func() {
		_, err := d.CreateDeploymentPublisherEnrollment(ctx, request)
		done <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(held.Conn().PgConn().PID()), done)
	// an enrollment waiting for its exact deployment must not exclude a read
	// of another deployment in the same project.
	read, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	scope := DeploymentScope{TeamID: project.TeamID, ProjectKey: project.ProjectKey, ActorID: project.ActorID}
	got, err := d.GetDeployment(read, scope, "staging")
	if err != nil || got.ID == deployment.ID {
		t.Fatal("queued enrollment excluded another deployment's reader", err)
	}
	if err := held.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); err != nil {
		t.Fatal("enrollment failed after its exact deployment lock was released", err)
	}
}

func TestIntegrationDeploymentEnrollmentWaitsForExclusiveAuthority(t *testing.T) {
	for _, completion := range []string{"commit", "rollback"} {
		t.Run(completion, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "enrollment_authority_"+completion)
			project, request := deploymentPublisherRequest(t, d, now)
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
				_, err := d.CreateDeploymentPublisherEnrollment(ctx, request)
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
					t.Fatal("enrollment bypassed committed authority revocation", err)
				}
			} else if err != nil {
				t.Fatal("rolled-back authority change denied enrollment", err)
			}
			var count int
			if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_enrollments
				WHERE idempotency_key=$1`, request.IdempotencyKey).Scan(&count); err != nil || count != want {
				t.Fatal("enrollment lost the authority transaction outcome", count, want, err)
			}
		})
	}
}
