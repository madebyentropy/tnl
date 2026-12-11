package state

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherRevocationSharesAuditOnlyServiceParents(t *testing.T) {
	for _, kind := range []string{"identity", "grant"} {
		t.Run(kind, func(t *testing.T) {
			f := readyPublisherAuditFixture(t, newServicePublicationFixture(t))
			actor := f.actor(t)
			enrollment := publisherEnrollment(t, f.database,
				serviceTestAuthority{TeamID: f.service.TeamID, ActingIdentityID: actor},
				PublisherScope{TeamID: f.service.TeamID, Kind: "service", ServiceID: f.service.ID}, f.now)
			public, _, err := publisherproof.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			idle, err := f.database.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, f.now)
			if err != nil {
				t.Fatal(err)
			}
			caller, _ := openAuditAuthorityReader(t, f)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := f.database.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate,
				auditWriteOwner{TeamID: text(f.service.TeamID)}); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				if kind == "identity" {
					done <- caller.RevokePublisherIdentity(ctx, f.service.TeamID, idle.ID, actor, f.now)
				} else {
					done <- caller.RevokePublisherGrant(ctx, f.service.TeamID, idle.ID, idle.GrantID, actor, f.now)
				}
			})
			revokePID := waitForPostgresBlock(t, ctx, f.database, int32(gate.Conn().PgConn().PID()), done)
			progress := make(chan error, 1)
			workers.Go(func() {
				_, err := caller.HeartbeatServiceRun(ctx, f.service.ID, f.run.RunID,
					f.run.Token, f.now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
				progress <- err
			})
			if blocked := observePublisherVisitorPolicyProgress(t, ctx, f.database, revokePID, progress); blocked != "" {
				t.Fatal("an audit-only parent excluded another publisher on the same service", blocked)
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); err != nil {
				t.Fatal("idle publisher revocation failed after its audit wait", err)
			}
			if err := caller.AuthorizeConnectorPeerWatch(ctx, f.service.ID, f.run.RunID,
				f.run.RunNumber, f.run.Token, f.now); err != nil {
				t.Fatal("idle publisher revocation changed the running publisher's authority", err)
			}
			var count int
			var published bool
			if err := f.database.pool.QueryRow(ctx, `SELECT count(*),COALESCE(bool_and(cursor IS NOT NULL),false)
				FROM control.service_audit_events WHERE publisher_identity_id=$1 AND event_type='publisher.revoke'`,
				idle.ID).Scan(&count, &published); err != nil || count == 0 || !published {
				t.Fatal("idle publisher revocation acknowledged without its audit", count, published, err)
			}
			workers.Wait()
		})
	}
}

func TestIntegrationPublisherRevocationAllowsSiblingRunProgress(t *testing.T) {
	for _, kind := range []string{"identity", "grant"} {
		t.Run(kind, func(t *testing.T) {
			reporting := readyPublisherAuditFixture(t, newServicePublicationFixture(t))
			target := reporting.sibling(t, "revoked-publisher", reporting.now)
			target.start(t, "revoked", reporting.now)
			target = readyPublisherAuditFixture(t, target)
			sibling := reporting.sibling(t, "continuing-publisher", reporting.now)
			sibling.start(t, "continuing", reporting.now)
			sibling = readyPublisherAuditFixture(t, sibling)
			caller, _ := openAuditAuthorityReader(t, reporting)
			actor := reporting.actor(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := reporting.database.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate,
				auditWriteOwner{TeamID: text(reporting.service.TeamID)}); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			batch := publisherAuditFixtureBatch(t, reporting)
			audited := make(chan error, 1)
			var result ServiceObservationResult
			workers.Go(func() {
				var err error
				result, err = caller.IngestServiceRunObservations(ctx, reporting.service.ID, reporting.run.RunID,
					reporting.run.Token, reporting.run.RunNumber, batch, reporting.now)
				audited <- err
			})
			gatePID := int32(gate.Conn().PgConn().PID())
			auditPID := waitForPostgresBlock(t, ctx, reporting.database, gatePID, audited)
			revoked := make(chan error, 1)
			workers.Go(func() {
				if kind == "identity" {
					revoked <- caller.RevokePublisherIdentity(ctx, target.service.TeamID, target.publisher.ID, actor, reporting.now)
				} else {
					revoked <- caller.RevokePublisherGrant(ctx, target.service.TeamID, target.publisher.ID, target.publisher.GrantID, actor, reporting.now)
				}
			})
			revokePID := waitForSiblingRevocationBlock(t, ctx, reporting.database, gatePID, auditPID, revoked)
			for _, operation := range []string{"renew", "policy"} {
				progress := make(chan error, 1)
				workers.Go(func() {
					if operation == "renew" {
						_, err := caller.HeartbeatServiceRun(ctx, sibling.service.ID, sibling.run.RunID,
							sibling.run.Token, reporting.now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
						progress <- err
					} else {
						progress <- caller.AuthorizeConnectorPeerWatch(ctx, sibling.service.ID, sibling.run.RunID,
							sibling.run.RunNumber, sibling.run.Token, reporting.now)
					}
				})
				if blocked := observePublisherVisitorPolicyProgress(t, ctx, reporting.database, revokePID, progress); blocked != "" {
					t.Fatalf("publisher revocation queued an unrelated sibling %s: %s", operation, blocked)
				}
			}
			select {
			case err := <-revoked:
				t.Fatal("revocation acknowledged before its audit publication", err)
			default:
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, audited); err != nil || result.Accepted != 1 {
				t.Fatal("report lost its committed acknowledgement", result, err)
			}
			if err := awaitIntegrationResult(t, ctx, revoked); err != nil {
				t.Fatal("publisher revocation failed after its audit wait", err)
			}
			if err := caller.AuthorizeConnectorPeerWatch(ctx, target.service.ID, target.run.RunID,
				target.run.RunNumber, target.run.Token, reporting.now); !errors.Is(err, ErrServiceAccess) {
				t.Fatal("revocation left its affected run authorized", err)
			}
			if err := caller.AuthorizeConnectorPeerWatch(ctx, sibling.service.ID, sibling.run.RunID,
				sibling.run.RunNumber, sibling.run.Token, reporting.now); err != nil {
				t.Fatal("revocation changed an unrelated sibling's authority", err)
			}
			workers.Wait()
		})
	}
}

// the old path queues at the reporting transaction's shared team guard. a
// narrowed path can reach the audit write wait directly. exclude the known report
// itself, and accept either demonstrated dependency without a scheduling sleep.
func waitForSiblingRevocationBlock(t *testing.T, ctx context.Context, d *Database, gate, audit int32, done <-chan error) int32 {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		var pid int32
		err := d.pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
			WHERE datname=current_database() AND pid<>$1
				AND pg_blocking_pids(pid) && $2::integer[]`, audit, []int32{gate, audit}).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatal("revocation returned before its expected publication dependency", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}
