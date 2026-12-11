package state

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// a new publisher's foreign-key wait must not consume existing publishers'
// watch authorization budgets. hold only the new publisher's identity row,
// then observe a real preparation reaching it before offering the watches.
func TestIntegrationPublisherWatchProgressDuringSiblingPreparation(t *testing.T) {
	for _, controlCount := range []int{1, 2} {
		t.Run(fmt.Sprintf("controls=%d", controlCount), func(t *testing.T) {
			const watches = 8
			// match the HTTP handler's authorization budget, including pool waits.
			const budget = 3 * time.Second
			f := newServicePublicationFixture(t)
			d, actor := f.database, f.actor(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			metadata := f.service.ServiceMetadata
			metadata.PublisherPool = true
			service, err := d.CreateServiceAt(ctx, f.service.TeamID, actor, "watch-startup", "watch-startup",
				ServicePlacement{}, time.Now(), metadata, &ProjectServiceConfiguration{Target: "http://localhost:3000"})
			if err != nil {
				t.Fatal(err)
			}
			controls := make([]*Database, controlCount)
			for index := range controls {
				control, err := Open(ctx, d.pool.Config().ConnString(), testStorageKey, "", d.managedURLMode)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(control.Close)
				if control.pool.Config().MaxConns != 8 {
					t.Fatal("watch startup proof requires eight connections per serving pool")
				}
				controls[index] = control
			}
			enroll := func() PublisherIdentity {
				t.Helper()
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
				return publisher
			}
			publishers := make([]PublisherIdentity, watches)
			runs := make([]ServiceRunState, watches)
			authorize := func(ctx context.Context, control *Database, run ServiceRunState) error {
				call, stop := context.WithTimeout(ctx, budget)
				defer stop()
				return control.AuthorizeConnectorPeerWatch(call, run.ServiceID, run.RunID, run.RunNumber, run.Token, time.Now())
			}
			for index := range runs {
				publishers[index] = enroll()
				prepared, err := d.PrepareServiceRun(ctx, service.ID, publishers[index], fmt.Sprintf("live-%d", index),
					time.Now(), ServiceRunRequest{Metadata: service.ServiceMetadata})
				if err != nil {
					t.Fatal(err)
				}
				runs[index], err = d.StartServiceRun(ctx, service.ID, prepared.RunID, prepared.RunNumber, publishers[index], time.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := authorize(ctx, controls[index%controlCount], runs[index]); err != nil {
					t.Fatal("watch was not authorized before sibling preparation", err)
				}
			}
			sibling := enroll()
			// use the fixture's separate pool for the row holder and diagnostics;
			// all application operations use the normal eight-connection controls.
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err := controlstatedb.New(gate).LockPublisherIdentity(ctx, sibling.ID); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			var prepared ServiceRunPreparation
			written := make(chan error, 1)
			workers.Go(func() {
				var err error
				prepared, err = controls[0].PrepareServiceRun(ctx, service.ID, sibling, "sibling",
					time.Now(), ServiceRunRequest{Metadata: service.ServiceMetadata})
				written <- err
			})
			writer := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), written)
			var statement, waitType, waitEvent string
			if err := d.pool.QueryRow(ctx, `SELECT query,wait_event_type,wait_event
				FROM pg_stat_activity WHERE pid=$1`, writer).Scan(&statement, &waitType, &waitEvent); err != nil {
				t.Fatal(err)
			}
			if diagnosticQueryName(statement) != "PrepareServiceRun" || waitType != "Lock" || waitEvent != "transactionid" {
				t.Fatalf("preparation did not reach its publisher foreign key: operation=%s wait=%s/%s",
					diagnosticQueryName(statement), waitType, waitEvent)
			}
			t.Logf("sibling preparation blocked on its own publisher: operation=PrepareServiceRun wait=%s/%s", waitType, waitEvent)
			for _, control := range controls {
				if err := authorize(ctx, control, f.run); err != nil {
					t.Fatal("sibling preparation excluded an independent service's watch before the burst", err)
				}
			}
			type result struct {
				index   int
				elapsed time.Duration
				err     error
			}
			results := make(chan result, watches)
			start := make(chan struct{})
			var entered sync.WaitGroup
			entered.Add(watches)
			for index, run := range runs {
				workers.Go(func() {
					entered.Done()
					<-start
					begin := time.Now()
					err := authorize(ctx, controls[index%controlCount], run)
					results <- result{index: index, elapsed: time.Since(begin), err: err}
				})
			}
			entered.Wait()
			close(start)
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			completed, failed := 0, 0
			seen := make([]bool, watches)
			loggedWait := false
			for received := 0; received < watches; {
				select {
				case result := <-results:
					received++
					if seen[result.index] {
						t.Errorf("duplicate watch result for publisher %d", result.index)
					}
					seen[result.index] = true
					if result.err != nil {
						failed++
						t.Errorf("publisher=%d watch authorization failed during sibling preparation after %s: %v",
							result.index, result.elapsed, result.err)
					} else {
						completed++
					}
				case <-tick.C:
					if loggedWait {
						continue
					}
					// diagnostics explain the current failure without requiring a
					// future implementation to retain this avoidable lock wait.
					var waiting int
					if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
						WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
						AND wait_event_type='Lock' AND wait_event='advisory'
						AND query LIKE '-- name: LockServicePublicationForRead%'`, writer).Scan(&waiting); err != nil {
						t.Fatal(err)
					}
					if waiting > 0 {
						t.Logf("watch wait chain: LockServicePublicationForRead -> PrepareServiceRun -> sibling publisher row; observed_waiters=%d",
							waiting)
						loggedWait = true
						tick.Stop()
					}
				case <-ctx.Done():
					t.Fatalf("watch results incomplete: offered=%d received=%d completed=%d failed=%d: %v",
						watches, received, completed, failed, ctx.Err())
				}
			}
			t.Logf("offered=%d completed=%d failed=%d controls=%d pool=8 authorization_budget=%s",
				watches, completed, failed, controlCount, budget)
			for index, received := range seen {
				if !received {
					t.Errorf("publisher=%d watch result missing", index)
				}
			}
			// release and finish the real startup even when the regression is red,
			// so a watch failure cannot conceal a preparation or cleanup failure.
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, written); err != nil {
				t.Fatal("sibling preparation failed after its publisher row was released", err)
			}
			workers.Wait()
			siblingRun, err := controls[0].StartServiceRun(ctx, service.ID, prepared.RunID, prepared.RunNumber, sibling, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			for index, run := range runs {
				control := controls[index%controlCount]
				if err := authorize(ctx, control, run); err != nil {
					t.Errorf("publisher=%d watch did not recover after sibling preparation: %v", index, err)
				}
				if err := d.RevokePublisherIdentity(ctx, service.TeamID, publishers[index].ID, actor, time.Now()); err != nil {
					t.Errorf("publisher=%d revocation cleanup: %v", index, err)
				}
				if err := authorize(ctx, control, run); !failure.Only(err, ErrServiceAccess) {
					t.Errorf("publisher=%d revoked watch did not return only authorization denial: %v", index, err)
				}
			}
			if err := authorize(ctx, controls[controlCount-1], siblingRun); err != nil {
				t.Error("revoking older publishers disturbed the new sibling's watch", err)
			}
			if err := d.RevokePublisherIdentity(ctx, service.TeamID, sibling.ID, actor, time.Now()); err != nil {
				t.Error("sibling revocation cleanup", err)
			}
			if err := d.CloseServiceRun(ctx, f.run.ServiceID, f.run.RunID, f.run.Token, time.Now()); err != nil {
				t.Error("independent service cleanup", err)
			}
			var retired int
			if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.service_runs
				WHERE service_id=$1 AND closed_at IS NOT NULL AND NOT assignments_open`, service.ID).Scan(&retired); err != nil || retired != watches+1 {
				t.Errorf("shared-service cleanup: retired=%d want=%d error=%v", retired, watches+1, err)
			}
			assertAssignmentTotals(t, d.pool, 0)
			t.Logf("cleanup: shared_runs_retired=%d independent_run_closed=true reserved_assignments=0", retired)
		})
	}
}
