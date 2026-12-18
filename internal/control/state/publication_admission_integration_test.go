package state

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

func TestIntegrationPublicationAdmissionLeavesPoolForLiveWork(t *testing.T) {
	f := newServicePublicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := f.database.admitPublication(ctx, observability.ControlAdmissionClose, "run", f.run.RunID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	calls, stop := context.WithCancel(ctx)
	defer stop()
	before := f.database.pool.Stat().AcquireCount()
	done := make(chan error, 6)
	for range cap(done) {
		workers.Go(func() {
			done <- f.database.CloseServiceRun(calls, f.service.ID, f.run.RunID, f.run.Token, f.now)
		})
	}
	waitForPublicationAdmissionPending(t, ctx, f.database.publicationAdmission, cap(done))
	if acquired := f.database.pool.Stat().AcquireCount() - before; acquired != 0 {
		t.Fatal("same-key lifecycle waiters acquired database connections", acquired)
	}
	if _, err := f.database.HeartbeatServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, f.now,
		ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
		t.Fatal("publication queue excluded a live renewal", err)
	}
	if err := f.database.AuthorizeConnectorPeerWatch(ctx, f.service.ID, f.run.RunID, f.run.RunNumber, f.run.Token, f.now); err != nil {
		t.Fatal("publication queue excluded a live watch", err)
	}
	stop()
	for range cap(done) {
		if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, context.Canceled) {
			t.Fatal("queued cancellation changed the operation result", err)
		}
	}
	workers.Wait()
	hold()
	if err := f.database.CloseServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, f.now); err != nil {
		t.Fatal("admission was not reusable after queued cancellations", err)
	}
	var exact bool
	if err := f.database.pool.QueryRow(ctx, `SELECT state='closed' AND closed_at IS NOT NULL
		AND (SELECT count(*)=1 FROM control.service_audit_events WHERE run_id=run.id AND event_type='run.close')
		FROM control.service_runs run WHERE id=$1`, f.run.RunID).Scan(&exact); err != nil || !exact {
		t.Fatal("queued cancellation changed durable closure or audit idempotency", exact, err)
	}
	assertAssignmentTotals(t, f.database.pool, 0)
}

func TestIntegrationEnrollmentAdmissionPreservesEntryDeadline(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, now := f.d, f.now
	proof, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "queued", now)
	proof.ExpiresAt = now.Add(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := d.admitPublication(ctx, observability.ControlAdmissionRegister, "integration-publisher", proof.IntegrationID+"/"+proof.ComputeID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	before := d.pool.Stat().AcquireCount()
	workers.Go(func() {
		_, err := d.RegisterIntegrationPublisher(ctx, proof, now)
		done <- err
	})
	waitForPublicationAdmissionPending(t, ctx, d.publicationAdmission, 1)
	if d.pool.Stat().AcquireCount() != before {
		t.Fatal("queued registration consumed a database connection")
	}
	waitPastAdmissionDeadline(t, ctx)
	hold()
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("admission reset the proof's original deadline", err)
	}
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.integration_publishers WHERE integration_id=$1`,
		proof.IntegrationID).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired queued registration consumed a project slot", count, err)
	}
}

func TestIntegrationPublisherRenewalBypassesFullRegistrationQueue(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, now, ctx := f.d, f.now, t.Context()
	proof, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "serving", now)
	live, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	d.publicationAdmission.capacity = 1
	release, err := d.admitPublication(ctx, observability.ControlAdmissionRegister, "integration-publisher", "queued")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	next, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "new", now)
	if _, err := d.RegisterIntegrationPublisher(ctx, next, now); !errors.Is(err, ErrPublicationAdmissionFull) {
		t.Fatal("new process bypassed the full registration queue", err)
	}
	next.Renewal = true
	if _, err := d.RegisterIntegrationPublisher(ctx, next, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("renewal created a new process", err)
	}
	proof.Renewal = true
	proof.VerifiedAt, proof.ExpiresAt = now.Add(time.Second), proof.ExpiresAt.Add(time.Second)
	renewed, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt)
	if err != nil || renewed.ID != live.ID || !renewed.ExpiresAt.After(live.ExpiresAt) {
		t.Fatal("new registrations stalled a live process lease", err)
	}
}

func TestIntegrationRenewalAdmissionPreservesEntryDeadline(t *testing.T) {
	f := newServicePublicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := f.database.admitPublication(ctx, observability.ControlAdmissionRenew, "renewal", f.run.RunID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	before := f.database.pool.Stat().AcquireCount()
	workers.Go(func() {
		_, err := f.database.HeartbeatServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token,
			f.run.ServingUntil.Add(-100*time.Millisecond), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
		done <- err
	})
	waitForPublicationAdmissionPending(t, ctx, f.database.publicationAdmission, 1)
	if f.database.pool.Stat().AcquireCount() != before {
		t.Fatal("queued renewal borrowed a database connection")
	}
	waitPastAdmissionDeadline(t, ctx)
	hold()
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("admission reset the run's original serving deadline", err)
	}
	var unchanged bool
	if err := f.database.pool.QueryRow(ctx, `SELECT publisher_expires_at=$2 FROM control.service_runs WHERE id=$1`,
		f.run.RunID, timestamptz(f.run.ExpiresAt)).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("expired queued renewal changed the run deadline", unchanged, err)
	}
}

func TestIntegrationEnrollmentCreationAdmissionPreservesEntryDeadline(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, now := f.d, f.now
	proof, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "retry", now)
	proof.ExpiresAt = now.Add(100 * time.Millisecond)
	original, err := d.RegisterIntegrationPublisher(t.Context(), proof, now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := d.admitPublication(ctx, observability.ControlAdmissionRegister, "integration-publisher", proof.IntegrationID+"/"+proof.ComputeID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	proof.VerifiedAt, proof.ExpiresAt = now.Add(time.Millisecond), now.Add(time.Minute)
	workers.Go(func() {
		_, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt)
		done <- err
	})
	waitForPublicationAdmissionPending(t, ctx, d.publicationAdmission, 1)
	waitPastAdmissionDeadline(t, ctx)
	hold()
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("queued retry extended an expired process lease", err)
	}
	var unchanged bool
	if err := d.pool.QueryRow(ctx, `SELECT lease_expires_at=$2 FROM control.integration_publishers
		WHERE publisher_identity_id=$1`, original.ID, original.ExpiresAt).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("retry changed the original lease", err)
	}
}

func TestIntegrationPublicationAdmissionPreservesManagementCredentialDeadline(t *testing.T) {
	for _, operation := range []string{"create", "delete"} {
		t.Run(operation, func(t *testing.T) {
			f := newDeploymentRevocationRunFixture(t, false)
			d, now := f.database, f.now
			registration, private := managementRegistration(t, f.scope, now)
			credential, err := d.RegisterDeploymentCredential(t.Context(), registration)
			if err != nil {
				t.Fatal(err)
			}
			access := managementAccess(t, d, credential, private, now)
			scope := f.scope
			scope.AccessToken, scope.ActorID = access.Token, ""
			at := access.Until.Add(-100 * time.Millisecond)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			before := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID)
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err := gate.Exec(ctx, `SELECT project_key FROM control.applied_projects
				WHERE team_id=$1 AND project_key=$2 FOR UPDATE`, scope.TeamID, scope.ProjectKey); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				if operation == "create" {
					_, err := d.CreateDeployment(ctx, CreateDeploymentRequest{DeploymentScope: scope, Name: "queued",
						IdempotencyKey: "queued", Targets: map[string]DeploymentTarget{"db": {Address: "db.internal:5432"}}, Now: at})
					done <- err
				} else {
					done <- d.DeleteDeployment(ctx, scope, f.replica.EnvironmentID, f.replica.Revision, at)
				}
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			waitPastAdmissionDeadline(t, ctx)
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("admission extended management credential authority", err)
			}
			if _, err := d.GetDeployment(ctx, f.scope, "queued"); !errors.Is(err, ErrDeploymentNotFound) || snapshotDeploymentRevocation(t, ctx, d, f.replica.ID) != before {
				t.Fatal("expired queued management call changed durable state", err)
			}
		})
	}
}

// the caller enters with 100 ms of authority left. cross that deadline only
// after observing the queued call; wall time is the behavior under test.
func waitPastAdmissionDeadline(t *testing.T, ctx context.Context) {
	t.Helper()
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func waitForPublicationAdmissionPending(t *testing.T, ctx context.Context, a *publicationAdmission, want int) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		a.mu.Lock()
		pending := len(a.pending)
		a.mu.Unlock()
		if pending == want {
			return
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("publication callers did not reach the bounded queue", pending, want, ctx.Err())
		}
	}
}
