package state

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// establish the policy snapshot while a real sibling preparation owns the
// preparation guard. the policy waits only for the actual service row holder,
// not for preparation's queue or its non-key run counter update.
func TestIntegrationPublisherPolicySnapshotAfterSiblingPrepare(t *testing.T) {
	f := newServicePublicationFixture(t)
	d, now := f.database, f.now
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	metadata := f.service.ServiceMetadata
	metadata.PublisherPool = true
	service, err := d.CreateServiceAt(ctx, f.service.TeamID, f.actor(t), "shared-policy", "shared-policy",
		ServicePlacement{}, now, metadata, &ProjectServiceConfiguration{Target: "http://localhost:3000"})
	if err != nil {
		t.Fatal(err)
	}
	enroll := func() PublisherIdentity {
		t.Helper()
		enrollment := publisherEnrollment(t, d, serviceTestAuthority{TeamID: service.TeamID, ActingIdentityID: f.actor(t)},
			PublisherScope{TeamID: service.TeamID, Kind: "service", ServiceID: service.ID}, now)
		public, _, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publisher, err := d.RedeemPublisherEnrollment(ctx, enrollment.Key, public, now)
		if err != nil {
			t.Fatal(err)
		}
		return publisher
	}
	first, sibling := enroll(), enroll()
	prepared, err := d.PrepareServiceRun(ctx, service.ID, first, "first", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	run, err := d.StartServiceRun(ctx, service.ID, prepared.RunID, prepared.RunNumber, first, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.PrepareVisitorSigningKeys(ctx, testVisitorIssuer, now); err != nil {
		t.Fatal(err)
	}
	tracer := &policyConflictTracer{t: t}
	config := d.pool.Config()
	config.MaxConns = 8
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reader := &Database{pool: pool, storageKey: d.storageKey}
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if err := lockEnabledService(ctx, gate, service.ID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	written, read := make(chan error, 1), make(chan error, 1)
	workers.Go(func() {
		_, err := d.PrepareServiceRun(ctx, service.ID, sibling, "sibling", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
		written <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), written)
	workers.Go(func() {
		call, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		_, err := reader.readPublisherVisitorPolicyTransaction(call, visitorscope.Scope{Kind: visitorscope.Service, ID: service.ID},
			run.RunID, run.RunNumber, run.Token, 0, now, "")
		read <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), read)
	independent, stop := context.WithTimeout(ctx, time.Second)
	_, err = reader.ReadPublisherVisitorPolicy(independent, visitorscope.Scope{Kind: visitorscope.Service, ID: f.service.ID},
		f.run.RunID, f.run.RunNumber, f.run.Token, 0, now)
	stop()
	if err != nil {
		t.Fatal("shared-service startup excluded an independent service's policy", err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, written); err != nil {
		t.Fatal("sibling preparation failed", err)
	}
	if err := awaitIntegrationResult(t, ctx, read); err != nil {
		t.Fatal("sibling preparation invalidated the policy observation", err)
	}
}

// exact-run renewal is a different conflict from sibling preparation. a full
// observation retry must still authorize the renewed run from a fresh snapshot.
func TestIntegrationPublisherPolicyRetriesExactRunRenewal(t *testing.T) {
	testPublisherObservationRetriesExactRunRenewal(t, "policy")
}

func TestIntegrationPublisherWatchRetriesExactRunRenewal(t *testing.T) {
	testPublisherObservationRetriesExactRunRenewal(t, "watch")
}

func TestIntegrationPublisherWatchBatchRetriesExactRunRenewal(t *testing.T) {
	testPublisherObservationRetriesExactRunRenewal(t, "watch batch")
}

func testPublisherObservationRetriesExactRunRenewal(t *testing.T, operation string) {
	t.Helper()
	for _, mode := range []pgx.QueryExecMode{pgx.QueryExecModeCacheStatement, pgx.QueryExecModeExec} {
		t.Run(mode.String(), func(t *testing.T) {
			testPublisherObservationRetriesExactRunRenewalMode(t, operation, mode)
		})
	}
}

func testPublisherObservationRetriesExactRunRenewalMode(t *testing.T, operation string, mode pgx.QueryExecMode) {
	t.Helper()
	f := newServicePublicationFixture(t)
	d := f.database
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := d.PrepareVisitorSigningKeys(ctx, testVisitorIssuer, f.now); err != nil {
		t.Fatal(err)
	}
	failures := make(chan policyQueryFailure, 16)
	config := d.pool.Config()
	config.MaxConns = 8
	config.ConnConfig.DefaultQueryExecMode = mode
	config.ConnConfig.Tracer = &policyConflictTracer{t: t, failures: failures}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reader := &Database{pool: pool, storageKey: d.storageKey}
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := gate.Exec(ctx, `SELECT id FROM control.service_runs WHERE id=$1 FOR UPDATE`, f.run.RunID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	renewed, read := make(chan error, 1), make(chan error, 1)
	var watchTiming WatchAuthorizationTiming
	workers.Go(func() {
		_, err := d.HeartbeatServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, f.now,
			ServiceRunHealth{Healthy: true, StreamCapacity: 64})
		renewed <- err
	})
	writer := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), renewed)
	workers.Go(func() {
		call, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		if operation == "watch" || operation == "watch batch" {
			call, detail := WithWatchAuthorizationDiagnostics(call)
			var err error
			if operation == "watch batch" {
				var results []error
				results, err = reader.AuthorizeConnectorPeerWatches(call, []controlv1.PublisherWatchRun{{
					ServiceId: f.service.ID, ServiceRunId: f.run.RunID, RunNumber: f.run.RunNumber, RunToken: f.run.Token,
				}})
				if err == nil && len(results) == 1 {
					err = results[0]
				}
			} else {
				err = reader.AuthorizeConnectorPeerWatch(call, f.service.ID, f.run.RunID, f.run.RunNumber, f.run.Token, f.now)
			}
			watchTiming = detail.Snapshot()
			read <- err
			return
		}
		_, err := reader.ReadPublisherVisitorPolicy(call, visitorscope.Scope{Kind: visitorscope.Service, ID: f.service.ID},
			f.run.RunID, f.run.RunNumber, f.run.Token, 0, f.now)
		read <- err
	})
	waitForPostgresBlock(t, ctx, d, writer, read)
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, renewed); err != nil {
		t.Fatal("exact-run renewal failed", err)
	}
	if err := awaitIntegrationResult(t, ctx, read); err != nil {
		var rollback *RollbackFailure
		if errors.As(err, &rollback) {
			t.Logf("rollback operation=%T %v cleanup=%T %v", rollback.OperationErr, rollback.OperationErr, rollback.RollbackErr, rollback.RollbackErr)
		}
		var batch *WatchBatchCloseFailure
		if errors.As(err, &batch) {
			t.Logf("batch operation=%T %v cleanup=%T %v", batch.OperationErr, batch.OperationErr, batch.CloseErr, batch.CloseErr)
			first, firstOK := batch.OperationErr.(*pgconn.PgError)
			second, secondOK := batch.CloseErr.(*pgconn.PgError)
			if firstOK && secondOK {
				t.Logf("batch PostgreSQL error pointers_equal=%t all_fields_equal=%t", first == second, *first == *second)
			}
		}
		t.Logf("watch timing=%+v", watchTiming)
		t.Fatalf("%s observation did not retry the exact-run conflict: %v", operation, err)
	}
	workers.Wait()
	if pool.Stat().AcquiredConns() != 0 {
		t.Fatal("observation retry retained a database connection")
	}
	close(failures)
	var conflicts int
	for failure := range failures {
		if failure.operation != "ObserveServiceRun" || failure.code != "40001" {
			t.Errorf("unexpected policy conflict: %+v", failure)
		}
		conflicts++
	}
	if conflicts != 1 {
		t.Fatalf("expected one synchronized exact-run conflict, got %d", conflicts)
	}
	if operation != "policy" && (watchTiming.Attempts != 2 || watchTiming.Retries != 1 || watchTiming.FailedAttempts != 1) {
		t.Fatal("watch retry timing lost an attempt", watchTiming)
	}
	t.Logf("%s observation recovered after one ObserveServiceRun SQLSTATE=40001 conflict", operation)
}

type policyQueryFailure struct{ operation, code string }

type policyConflictTracer struct {
	t        *testing.T
	failures chan policyQueryFailure
}
type policyConflictQueryKey struct{}
type policyConflictBatchKey struct{}

func (r *policyConflictTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, policyConflictQueryKey{}, diagnosticQueryName(data.SQL))
}

func (r *policyConflictTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	r.record(ctx.Value(policyConflictQueryKey{}).(string), data.Err)
}

func (*policyConflictTracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return context.WithValue(ctx, policyConflictBatchKey{}, make(map[pgconn.PgError]bool))
}

func (r *policyConflictTracer) TraceBatchQuery(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	// ordinary execution repeats one server error for each skipped statement.
	// count that exact error once per batch; a different error remains visible.
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr != nil {
		seen := ctx.Value(policyConflictBatchKey{}).(map[pgconn.PgError]bool)
		if seen[*pgErr] {
			r.t.Logf("skipped batch statement repeated SQLSTATE=%s", pgErr.Code)
			return
		}
		seen[*pgErr] = true
	}
	r.record(diagnosticQueryName(data.SQL), data.Err)
}

func (*policyConflictTracer) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func (r *policyConflictTracer) record(operation string, err error) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr != nil {
		r.t.Logf("observation query=%s SQLSTATE=%s", operation, pgErr.Code)
		if r.failures != nil {
			select {
			case r.failures <- policyQueryFailure{operation: operation, code: pgErr.Code}:
			default:
				r.t.Error("policy conflict recorder exhausted")
			}
		}
	}
}

func TestPublisherPolicyConflictTracerRetainsDifferentBatchErrors(t *testing.T) {
	failures := make(chan policyQueryFailure, 4)
	tracer := &policyConflictTracer{t: t, failures: failures}
	ctx := tracer.TraceBatchStart(t.Context(), nil, pgx.TraceBatchStartData{})
	first := &pgconn.PgError{Code: "40001", Routine: "ExecLockRows"}
	repeated, independent := *first, *first
	independent.Routine = "different"
	for _, err := range []error{first, &repeated, &independent} {
		tracer.TraceBatchQuery(ctx, nil, pgx.TraceBatchQueryData{SQL: "-- name: ObserveServiceRun :one", Err: err})
	}
	if len(failures) != 2 {
		t.Fatal("batch recorder discarded a distinct server failure or counted a repeated error twice")
	}
	ctx = tracer.TraceBatchStart(t.Context(), nil, pgx.TraceBatchStartData{})
	tracer.TraceBatchQuery(ctx, nil, pgx.TraceBatchQueryData{SQL: "-- name: ObserveServiceRun :one", Err: first})
	if len(failures) != 3 {
		t.Fatal("batch recorder reused another attempt's errors")
	}
}
