package state

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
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
	d, now, _, _ := newPublishRunPrerequisites(t)
	_, request := deploymentPublisherRequest(t, d, now)
	enrollment, err := d.CreateDeploymentPublisherEnrollment(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := d.admitPublication(ctx, observability.ControlAdmissionEnrollment, "deployment-enrollment", enrollment.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	// enter with 100 ms left on the original credential. the explicit timer
	// below crosses that deadline only after the queue observation proves entry.
	workers.Go(func() {
		_, err := d.RedeemDeploymentPublisherEnrollment(ctx, enrollment.Key, public, enrollment.ExpiresAt.Add(-100*time.Millisecond))
		done <- err
	})
	waitForPublicationAdmissionPending(t, ctx, d.publicationAdmission, 1)
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	hold()
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrDeploymentPublisher) {
		t.Fatal("admission reset the enrollment's original deadline", err)
	}
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_members WHERE enrollment_id=$1`,
		enrollment.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired queued redemption consumed a durable enrollment slot", count, err)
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
	d, now, _, _ := newPublishRunPrerequisites(t)
	_, request := deploymentPublisherRequest(t, d, now)
	enrollment, err := d.CreateDeploymentPublisherEnrollment(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hold, err := d.admitPublication(ctx, observability.ControlAdmissionEnrollmentCreate, "deployment-setup",
		request.TeamID+"\x00"+request.ProjectKey+"\x00"+request.Selector)
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	request.Now = enrollment.ExpiresAt.Add(-100 * time.Millisecond)
	workers.Go(func() {
		_, err := d.CreateDeploymentPublisherEnrollment(ctx, request)
		done <- err
	})
	waitForPublicationAdmissionPending(t, ctx, d.publicationAdmission, 1)
	waitPastAdmissionDeadline(t, ctx)
	hold()
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherEnrollment) {
		t.Fatal("admission recovered an expired enrollment secret", err)
	}
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_enrollments
		WHERE deployment_id=$1`, enrollment.DeploymentID).Scan(&count); err != nil || count != 1 {
		t.Fatal("expired recovery replaced the original enrollment", count, err)
	}
}

func TestIntegrationPublicationAdmissionPreservesManagementCredentialDeadline(t *testing.T) {
	for _, operation := range []string{"enrollment", "revocation"} {
		t.Run(operation, func(t *testing.T) {
			d, now, _, _ := newPublishRunPrerequisites(t)
			project, setup := deploymentPublisherRequest(t, d, now)
			enrollment, err := d.CreateDeploymentPublisherEnrollment(t.Context(), setup)
			if err != nil {
				t.Fatal(err)
			}
			publisher := enrollAppliedDeployment(t, d, project, enrollment, now)
			registration, private := managementRegistration(t, setup.DeploymentScope, now)
			credential, err := d.RegisterDeploymentCredential(t.Context(), registration)
			if err != nil {
				t.Fatal(err)
			}
			access := managementAccess(t, d, credential, private, now)
			setup.AccessToken, setup.ActorID = access.Token, ""
			setup.Now = access.Until.Add(-100 * time.Millisecond)
			setup.IdempotencyKey = "queued-creation"
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			scope, key := "deployment-setup", setup.TeamID+"\x00"+setup.ProjectKey+"\x00"+setup.Selector
			if operation == "revocation" {
				scope, key = "publisher", publisher.member.PublisherIdentityID
			}
			hold, err := d.admitPublication(ctx, observability.ControlAdmissionEnrollmentCreate, scope, key)
			if err != nil {
				t.Fatal(err)
			}
			defer hold()
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				if operation == "enrollment" {
					_, err := d.CreateDeploymentPublisherEnrollment(ctx, setup)
					done <- err
				} else {
					done <- d.RevokeDeploymentPublisher(ctx, setup.DeploymentScope, setup.Selector,
						publisher.member.PublisherIdentityID, setup.Now)
				}
			})
			waitForPublicationAdmissionPending(t, ctx, d.publicationAdmission, 1)
			waitPastAdmissionDeadline(t, ctx)
			hold()
			if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("admission extended management credential authority", err)
			}
			var unchanged bool
			if err := d.pool.QueryRow(ctx, `SELECT revoked_at IS NULL AND
				(SELECT count(*)=1 FROM control.deployment_publisher_enrollments WHERE deployment_id=$2)
				FROM control.publisher_identities WHERE id=$1`, publisher.member.PublisherIdentityID, enrollment.DeploymentID).
				Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("expired queued management call changed durable state", unchanged, err)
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
