package state

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
)

func TestIntegrationPublicationAdmissionBoundsAuditMutationRenewalChain(t *testing.T) {
	for _, mutation := range []string{"create", "previous-revocation", "revocation"} {
		for _, completion := range []string{"cancel", "commit"} {
			t.Run(mutation+"/"+completion, func(t *testing.T) {
				testPublicationAdmissionLockChain(t, mutation, completion)
			})
		}
	}
}

func TestIntegrationPublicationAdmissionEnrollmentBurstLeavesOtherTeamLive(t *testing.T) {
	f := newServicePublicationFixture(t)
	db, now := f.database, f.now
	other := newRestorationOtherTeamPublication(t, f, "admission-independent", now)
	other.start(t, "first", now)
	request := appliedProjectRequest(t, db, now)
	request.TeamID, request.ActorID = f.service.TeamID, f.actor(t)
	request = selectedProjectRequest(request, "production")
	host := pairPublicationHost(t, db, &request)
	if _, err := db.PushEnvironment(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	proof, _ := testPublisherProof(t, host.installation, host.integration.ID, "retry", now)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	caller, err := Open(ctx, db.pool.Config().ConnString(), testStorageKey, "", db.managedURLMode)
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	gate, err := db.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := controlstatedb.New(gate).LockLocalTeamForMutation(ctx, f.service.TeamID); err != nil {
		t.Fatal(err)
	}
	before := caller.pool.Stat().AcquireCount()
	calls, stop := context.WithCancel(ctx)
	defer stop()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 6)
	for range cap(done) {
		workers.Go(func() {
			_, err := caller.RegisterIntegrationPublisher(calls, proof, now)
			done <- err
		})
	}
	waitForPostgresBlock(t, ctx, db, int32(gate.Conn().PgConn().PID()), done)
	waitForPublicationAdmissionPending(t, ctx, caller.publicationAdmission, cap(done)-1)
	if count := caller.pool.Stat().AcquireCount() - before; count != 1 {
		t.Fatal("registration retries acquired connections", count)
	}
	if _, err := caller.HeartbeatServiceRun(ctx, other.service.ID, other.run.RunID, other.run.Token, now,
		ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
		t.Fatal("one team's queued registrations excluded another team's renewal", err)
	}
	if err := caller.AuthorizeConnectorPeerWatch(ctx, other.service.ID, other.run.RunID, other.run.RunNumber,
		other.run.Token, now); err != nil {
		t.Fatal("one team's queued registrations excluded another team's watch", err)
	}
	stop()
	for range cap(done) {
		if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, context.Canceled) {
			t.Fatal("canceled registration burst changed its result", err)
		}
	}
	workers.Wait()
	// pgx destroys a canceled connection asynchronously after Release returns.
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for caller.pool.Stat().AcquiredConns() != 0 {
		select {
		case <-ctx.Done():
			t.Fatal("canceled registration burst retained connections", ctx.Err())
		case <-tick.C:
		}
	}
	var count int
	if err := db.pool.QueryRow(ctx, `SELECT count(*) FROM control.integration_publishers
		WHERE integration_id=$1`, host.integration.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("canceled registration burst created durable credentials", count, err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := caller.RegisterIntegrationPublisher(ctx, proof, now); err != nil {
		t.Fatal("canceled registration burst leaked admission", err)
	}
}

// previous revocation writers retain exclusive team authority, so admission
// still bounds their queue of sibling renewals. current direct revocation and
// environment creation share team authority: they may wait, but unrelated siblings renew.
func testPublicationAdmissionLockChain(t *testing.T, mutation, completion string) {
	t.Helper()
	f := newServicePublicationFixture(t)
	db, run, now := f.database, f.run, f.now
	installPrivateTestCertificate(t, db, f.prepared, run, now)
	f.readyConnections(t, now)
	actor := f.actor(t)
	var create CreateDeploymentRequest
	if mutation == "create" {
		request := appliedProjectRequest(t, db, now)
		request.TeamID, request.ActorID = f.service.TeamID, actor
		request = selectedProjectRequest(request, "production")
		if _, err := db.ApplyProjectConfiguration(t.Context(), request); err != nil {
			t.Fatal(err)
		}
		create = CreateDeploymentRequest{
			DeploymentScope: DeploymentScope{TeamID: request.TeamID, ProjectKey: request.ProjectKey, ActorID: actor},
			Name:            "queued", IdempotencyKey: "queued-environment", Now: now,
			Targets: map[string]DeploymentTarget{"web": {Address: "http://web.internal:3000"}},
		}
	}
	siblings := make([]servicePublicationFixture, 6)
	for i := range siblings {
		s := f.sibling(t, fmt.Sprintf("sibling-%d", i), now)
		s.start(t, "first", now)
		installPrivateTestCertificate(t, db, s.prepared, s.run, now)
		s.readyConnections(t, now)
		siblings[i] = s
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	u, err := url.Parse(db.pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	params := u.Query()
	params.Set("pool_max_conns", "8")
	u.RawQuery = params.Encode()
	caller, err := Open(ctx, u.String(), testStorageKey, "", db.managedURLMode)
	if err != nil {
		t.Fatal(err)
	}
	defer caller.Close()
	if caller.pool.Config().MaxConns != 8 || caller.publicationAdmission.concurrency != 6 {
		t.Fatal("lock chain requires the unchanged eight-connection, six-call budget")
	}
	if err := caller.AuthorizeConnectorPeerWatch(ctx, run.ServiceID, run.RunID, run.RunNumber, run.Token, now); err != nil {
		t.Fatal(err)
	}
	watched := []ConnectorPeerWatchVersion{{RunID: run.RunID, Revision: -1}}
	blocker, err := db.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, blocker)
	if err := holdAuditWrites(ctx, blocker,
		auditWriteOwner{TeamID: text(f.service.TeamID)}); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	auditDone := make(chan error, 1)
	event := serviceaudit.Observation{
		EventID: serviceaudit.NewID(), RunID: run.RunID, RunNumber: run.RunNumber,
		ServiceID: run.ServiceID, ServiceKind: "service", VisitorConnectionID: mustOpaqueID(t, opaqueid.VisitorConnectionPrefix),
		EventType: "http.decision", OccurredAt: now, SourceIP: "192.0.2.10", Outcome: "allowed",
	}
	workers.Go(func() {
		_, err := caller.IngestServiceRunObservations(ctx, run.ServiceID, run.RunID, run.Token, run.RunNumber,
			serviceaudit.Batch{Events: []serviceaudit.Observation{event}}, now)
		auditDone <- err
	})
	auditPID := waitForPostgresBlock(t, ctx, db, int32(blocker.Conn().PgConn().PID()), auditDone)
	writerContext, stopWriter := context.WithCancel(ctx)
	defer stopWriter()
	writerDone := make(chan error, 1)
	workers.Go(func() {
		if mutation == "create" {
			_, err := caller.CreateDeployment(writerContext, create)
			writerDone <- err
		} else if mutation == "previous-revocation" {
			writerDone <- func() (retErr error) {
				release, err := caller.admitPublication(writerContext, observability.ControlAdmissionRevoke, "publisher", f.publisher.ID)
				if err != nil {
					return err
				}
				defer release()
				tx, err := stagePreviousPublisherRevocation(writerContext, caller, f, "identity", actor)
				if err != nil {
					return err
				}
				defer rollback(writerContext, tx, "previous admitted publisher revocation", &retErr)()
				return tx.Commit(writerContext)
			}()
		} else {
			writerDone <- caller.RevokePublisherIdentity(writerContext, f.service.TeamID, f.publisher.ID, actor, now)
		}
	})
	var writerPID int32
	if mutation == "create" {
		writerPID = waitForEnvironmentAuditWrite(t, ctx, db, int32(blocker.Conn().PgConn().PID()), auditPID, writerDone)
	} else {
		writerPID = waitForPostgresBlock(t, ctx, db, auditPID, writerDone)
	}
	renewDone := make(chan error, len(siblings))
	for _, s := range siblings {
		workers.Go(func() {
			_, err := caller.HeartbeatServiceRun(ctx, s.service.ID, s.run.RunID, s.run.Token, now,
				ServiceRunHealth{Healthy: true, StreamCapacity: 64})
			renewDone <- err
		})
	}
	if mutation != "previous-revocation" {
		for range siblings {
			if err := awaitIntegrationResult(t, ctx, renewDone); err != nil {
				t.Fatal("shared-authority mutation waiting on its audit excluded a sibling renewal", err)
			}
		}
		if acquired := caller.pool.Stat().AcquiredConns(); acquired != 2 {
			t.Fatalf("blocked audit and mutation retained sibling connections: acquired=%d, want 2", acquired)
		}
	} else {
		waitForPublicationRenewalChain(t, ctx, db, caller, writerPID, len(siblings))
		if acquired := caller.pool.Stat().AcquiredConns(); acquired != 6 {
			t.Fatalf("audit, mutation, and renewals consumed watch headroom: acquired=%d, want 6", acquired)
		}
		waitForPublicationAdmissionPending(t, ctx, caller.publicationAdmission, 2)
	}
	budget, stop := context.WithTimeout(ctx, time.Second)
	_, watchErr := caller.CompareConnectorPeerWatchVersions(budget, watched)
	stop()
	if watchErr != nil {
		t.Fatal("lock chain stalled an authorized watch", watchErr)
	}
	for _, lease := range f.leases {
		if _, err := caller.RenewRelay(ctx, RelayRenewal{RelayLeaseIdentity: lease.RelayLeaseIdentity},
			now.Add(time.Second), 48*time.Hour); err != nil {
			t.Fatal("lock chain stalled a relay lease", err)
		}
	}
	if err := caller.Health(ctx); err != nil {
		t.Fatal("lock chain stalled readiness", err)
	}
	if completion == "cancel" {
		stopWriter()
		if err := awaitIntegrationResult(t, ctx, writerDone); !errors.Is(err, context.Canceled) {
			t.Fatal("queued mutation lost cancellation", err)
		}
	} else {
		if err := blocker.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := awaitIntegrationResult(t, ctx, auditDone); err != nil {
			t.Fatal("audit failed after releasing its clock", err)
		}
		if err := awaitIntegrationResult(t, ctx, writerDone); err != nil {
			t.Fatal("queued mutation failed after audit commit", err)
		}
	}
	if mutation == "previous-revocation" {
		for range siblings {
			if err := awaitIntegrationResult(t, ctx, renewDone); err != nil {
				t.Fatal("independent run renewal did not finish", err)
			}
		}
	}
	if _, err := caller.CompareConnectorPeerWatchVersions(ctx, watched); err != nil {
		t.Fatal("watch failed after renewals", err)
	}
	if completion == "cancel" {
		select {
		case err := <-auditDone:
			t.Fatal("audit escaped its still-held clock", err)
		default:
		}
		if err := blocker.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := awaitIntegrationResult(t, ctx, auditDone); err != nil {
			t.Fatal("audit failed after mutation cancellation and persistence release", err)
		}
	}
	workers.Wait()
	var stored int
	if err := caller.pool.QueryRow(ctx, `SELECT count(*) FROM control.service_audit_events WHERE id=$1`, event.EventID).
		Scan(&stored); err != nil || stored != 1 {
		t.Fatal("audit was lost or duplicated across the lock queue", stored, err)
	}
	if mutation == "create" {
		want := 1
		if completion == "cancel" {
			want = 0
		}
		if err := caller.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployments
			WHERE create_idempotency_key=$1`, create.IdempotencyKey).Scan(&stored); err != nil || stored != want {
			t.Fatal("environment creation did not retain its commit or rollback outcome", stored, want, err)
		}
	}
}

func waitForEnvironmentAuditWrite(t *testing.T, ctx context.Context, observer *Database, gate, audit int32, done <-chan error) int32 {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		var pid int32
		err := observer.pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
			WHERE datname=current_database() AND pid<>$2 AND $1=ANY(pg_blocking_pids(pid))`, gate, audit).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatal("environment creation ended before reaching its audit persistence wait", err)
		case <-ctx.Done():
			t.Fatal("environment creation queued behind team authority instead of sharing it", ctx.Err())
		case <-tick.C:
		}
	}
}

func waitForPublicationRenewalChain(t *testing.T, ctx context.Context, observer, caller *Database, writer int32, want int) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		var blocked int
		if err := observer.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))`, writer).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		caller.publicationAdmission.mu.Lock()
		pending := len(caller.publicationAdmission.pending)
		caller.publicationAdmission.mu.Unlock()
		if blocked+pending == want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("renewals did not reach the database or admission queue", blocked, pending, want, ctx.Err())
		case <-tick.C:
		}
	}
}
