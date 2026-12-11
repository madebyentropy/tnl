package state

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/benchmark"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestBenchmarkReferenceControl(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierDatabaseLoad)
	samples := benchmark.Samples(t)
	if *loadPublicURLs != 32 || *loadDelay != 0 {
		t.Fatal("reference control benchmarks require 32 services and no artificial delay")
	}
	f := newControlLoadFixture(t)
	d := &Database{storageKey: f.database.storageKey, activity: &queryActivity{}, connections: &connectionActivity{}}
	config := f.database.pool.Config()
	config.MinConns, config.MaxConns = 0, 8
	config.ConnConfig.Tracer = &mixedWorkflowTracer{queryDelayTracer: &queryDelayTracer{
		connectionTracer: &connectionTracer{queries: d.activity, connections: d.connections},
	}}
	var err error
	d.pool, err = pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	d.publicationAdmission = newPublicationAdmission(config.MaxConns)
	t.Cleanup(d.Close)
	if err := d.pool.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	results := &benchmark.Measurements{}
	for _, count := range []int{1, 32} {
		for sample := range samples + 1 {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			stats := &mixedQueryTrace{}
			measured := context.WithValue(ctx, mixedQueryTraceKey{}, stats)
			runs := make([]ServiceRunState, count)
			started := time.Now()
			referenceControlParallel(t, count, func(index int) error {
				service, publisher := f.services[index], f.publishers[index]
				prepared, err := d.PrepareServiceRun(measured, service.ID, publisher, fmt.Sprintf("reference-%d-%d", count, sample), f.now, f.request(index))
				if err == nil {
					runs[index], err = d.StartServiceRun(measured, service.ID, prepared.RunID, prepared.RunNumber, publisher, f.now)
				}
				return err
			})
			elapsed := time.Since(started)
			if sample != 0 {
				results.Duration(fmt.Sprintf("control.startup.latency.%d", count), elapsed/time.Duration(count))
				results.Add(fmt.Sprintf("control.startup.exchanges.%d", count), float64(stats.exchanges.Load())/float64(count))
			}
			for index, run := range runs {
				if err := d.CloseServiceRun(ctx, f.services[index].ID, run.RunID, run.Token, f.now); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
		}
	}
	sessions := readySteadyLoadSessions(t, f)
	for _, count := range []int{1, 32} {
		watched := make([]controlv1.PublisherWatchRun, count)
		for index, session := range sessions[:count] {
			watched[index] = controlv1.PublisherWatchRun{ServiceId: session.service.ID, ServiceRunId: session.run.RunID, RunNumber: session.run.RunNumber, RunToken: session.run.Token}
		}
		for _, operation := range []string{"renewal", "watch"} {
			for sample := range samples + 1 {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				stats := &mixedQueryTrace{}
				measured := context.WithValue(ctx, mixedQueryTraceKey{}, stats)
				started := time.Now()
				if operation == "renewal" {
					referenceControlParallel(t, count, func(index int) error {
						session := sessions[index]
						run, err := d.HeartbeatServiceRun(measured, session.service.ID, session.run.RunID, session.run.Token, f.now, ServiceRunHealth{Healthy: true, StreamCapacity: 64})
						if err == nil && (run.RunID != session.run.RunID || run.State != "ready") {
							return fmt.Errorf("reference renewal changed its ready run")
						}
						return err
					})
				} else {
					authorized, err := d.AuthorizeConnectorPeerWatches(measured, watched)
					if err != nil || len(authorized) != count {
						t.Fatal("reference watch batch", err)
					}
					for _, err := range authorized {
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				elapsed := time.Since(started)
				if sample != 0 {
					results.Duration(fmt.Sprintf("control.%s.latency.%d", operation, count), elapsed/time.Duration(count))
					results.Add(fmt.Sprintf("control.%s.exchanges.%d", operation, count), float64(stats.exchanges.Load())/float64(count))
				}
				cancel()
			}
		}
	}
	for _, session := range sessions {
		if err := d.CloseServiceRun(t.Context(), session.service.ID, session.run.RunID, session.run.Token, f.now); err != nil {
			t.Fatal(err)
		}
	}
	assertAssignmentTotals(t, f.database.pool, 0)
	results.Write(t, "control")
}

func referenceControlParallel(t *testing.T, count int, operation func(int) error) {
	t.Helper()
	failures := make(chan error, count)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for index := range count {
		workers.Go(func() {
			<-start
			if err := operation(index); err != nil {
				failures <- err
			}
		})
	}
	close(start)
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if t.Failed() {
		t.FailNow()
	}
}
