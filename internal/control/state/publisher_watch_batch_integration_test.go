package state

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationPublisherWatchBatchRoundTrips(t *testing.T) {
	testPublisherWatchBatchRoundTrips(t, []time.Duration{0})
}

func TestLoadPublisherWatchBatchRoundTrips(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierDatabaseLoad)
	testPublisherWatchBatchRoundTrips(t, []time.Duration{0, 8 * time.Millisecond})
}

func testPublisherWatchBatchRoundTrips(t *testing.T, delays []time.Duration) {
	t.Helper()
	f := newServicePublicationFixture(t)
	d, actor := f.database, f.actor(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	metadata := f.service.ServiceMetadata
	metadata.PublisherPool = true
	service, err := d.CreateServiceAt(ctx, f.service.TeamID, actor, "watch-batch", "watch-batch",
		ServicePlacement{}, time.Now(), metadata, &ProjectServiceConfiguration{Target: "localhost:3000"})
	if err != nil {
		t.Fatal(err)
	}
	// match the HTTP contract's maximum, with a distinct identity for each run.
	const total = 64
	publishers := make([]PublisherIdentity, 0, total)
	runs := make([]ServiceRunState, 0, total)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer stop()
		retired := 0
		for _, publisher := range publishers {
			if err := d.RevokePublisherIdentity(cleanup, service.TeamID, publisher.ID, actor, time.Now()); err != nil {
				t.Error("batch publisher cleanup", err)
			} else {
				retired++
			}
		}
		if err := d.CloseServiceRun(cleanup, f.run.ServiceID, f.run.RunID, f.run.Token, time.Now()); err != nil {
			t.Error("fixture run cleanup", err)
		}
		t.Logf("cleanup: enrolled=%d revoked=%d", len(publishers), retired)
		assertAssignmentTotalsContext(t, cleanup, d.pool, 0)
		t.Log("cleanup: reserved_assignments=0")
	})
	for index := range total {
		enrollment := publisherEnrollment(t, d, serviceTestAuthority{TeamID: service.TeamID, ActingIdentityID: actor},
			PublisherScope{TeamID: service.TeamID, Kind: "service", ServiceID: service.ID}, time.Now())
		public, _, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publisher, err := d.RedeemPublisherEnrollment(ctx, enrollment.Key, public, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		publishers = append(publishers, publisher)
		prepared, err := d.PrepareServiceRun(ctx, service.ID, publisher, fmt.Sprintf("run-%d", index), time.Now(),
			ServiceRunRequest{Metadata: service.ServiceMetadata})
		if err != nil {
			t.Fatal(err)
		}
		run, err := d.StartServiceRun(ctx, service.ID, prepared.RunID, prepared.RunNumber, publisher, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, run)
	}
	for _, delay := range delays {
		t.Run(delay.String(), func(t *testing.T) {
			config := d.pool.Config()
			config.MinConns, config.MaxConns = 0, 8
			reader := &Database{storageKey: d.storageKey, activity: &queryActivity{}, connections: &connectionActivity{}}
			tracer := &watchBatchExchangeTracer{
				queryDelayTracer: &queryDelayTracer{
					connectionTracer: &connectionTracer{queries: reader.activity, connections: reader.connections},
					delay:            delay,
				},
			}
			config.ConnConfig.Tracer = tracer
			reader.pool, err = pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			if err := reader.pool.Ping(ctx); err != nil {
				t.Fatal(err)
			}
			tracer.exchanges.Store(0)
			// a fixed driver-completion delay models one cost per round trip.
			// it is not production latency or a network emulator.
			call, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			call, diagnostics := WithWatchAuthorizationDiagnostics(call)
			started := time.Now()
			watched := make([]controlv1.PublisherWatchRun, len(runs))
			for i, run := range runs {
				watched[i] = controlv1.PublisherWatchRun{
					ServiceId: service.ID, ServiceRunId: run.RunID, RunNumber: run.RunNumber, RunToken: run.Token,
				}
			}
			results, failure := reader.AuthorizeConnectorPeerWatches(call, watched)
			attempted, completed := len(results), 0
			for _, result := range results {
				if result == nil {
					completed++
				}
			}
			t.Logf("offered=%d attempted=%d completed=%d failed=%d unattempted=%d elapsed=%s delay_per_round_trip=%s database=%+v",
				len(runs), attempted, completed, attempted-completed, len(runs)-attempted, time.Since(started), delay, diagnostics.Snapshot())
			if failure != nil || completed != total {
				t.Fatalf("full watch batch exhausted its original budget: %v", failure)
			}
			// the routine regression checks the exchange budget, independent of
			// host speed. the opt-in latency case checks wall time separately.
			if exchanges := tracer.exchanges.Load(); exchanges > 4*total {
				t.Fatalf("watch authorization regressed its exchange budget: got %d, maximum %d", exchanges, 4*total)
			}
			if acquired := diagnostics.Snapshot().Acquires; acquired != 1 {
				t.Fatalf("watch authorization reentered the pool queue: got %d acquisitions, want 1", acquired)
			}
			if reader.PoolStats().AcquiredConns() != 0 {
				t.Fatal("completed batch retained a connection")
			}
		})
	}
}

type watchBatchExchangeTracer struct {
	*queryDelayTracer
	exchanges atomic.Int64
}

func (r *watchBatchExchangeTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	r.exchanges.Add(1)
	r.queryDelayTracer.TraceQueryEnd(ctx, conn, data)
}

func (r *watchBatchExchangeTracer) TraceBatchEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchEndData) {
	r.exchanges.Add(1)
	r.queryDelayTracer.TraceBatchEnd(ctx, conn, data)
}
