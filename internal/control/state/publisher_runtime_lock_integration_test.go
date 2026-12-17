package state

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherRuntimeAuthorityAfterIdentityWait(t *testing.T) {
	for _, outcome := range []string{"revoke", "rollback", "expire", "expire-offset-clock"} {
		t.Run(outcome, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "runtime_authority_wait")
			r := appliedProjectRequest(t, d, now)
			r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{},
				Services: map[string]ProjectServiceConfiguration{"api": {Target: "api.internal:3000"}}}
			r = selectedProjectRequest(r, "remote")
			host := pairPublicationHost(t, d, &r)
			if _, err := d.PushEnvironment(t.Context(), r); err != nil {
				t.Fatal(err)
			}
			first, second := host.register(t, d, r, false), host.register(t, d, r, false)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			// stage the authority row change before the runtime takes its first
			// identity lock. rollback must restore both authority and progress.
			if _, err := gate.Exec(ctx, `UPDATE control.publisher_identities SET revoked_at=$2 WHERE id=$1`,
				first.ID, now); err != nil {
				t.Fatal(err)
			}
			request := PublisherRuntimeRequest{PublisherIdentityID: first.ID,
				ScopeID: first.GrantID, ProcessRunID: strings.Repeat("a", 32), Action: "start",
				Audience: "https://control.example/v1/publisher-runtime", Now: time.Now()}
			if outcome == "expire-offset-clock" {
				// the authorization clock is relative to the supplied entry time,
				// not the wall clock when this test observes the row wait.
				request.Now = request.Now.Add(-time.Minute)
			}
			signedAt := request.Now
			if strings.HasPrefix(outcome, "expire") {
				signedAt = signedAt.Add(-publisherproof.AssertionLifetime + 2*time.Second)
			}
			request.Assertion, err = publisherproof.Sign(request.PublisherIdentityID, first.KeyID,
				publisherproof.RuntimeScope(request.ScopeID, request.Action, request.ProcessRunID, 0, ""),
				request.Audience, first.private, signedAt)
			if err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				_, err := d.PublisherRuntime(ctx, request)
				done <- err
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			independent := request
			independent.Now = time.Now()
			independent.PublisherIdentityID, independent.ScopeID = second.ID, second.GrantID
			independent.Assertion, err = publisherproof.Sign(independent.PublisherIdentityID, second.KeyID,
				publisherproof.RuntimeScope(independent.ScopeID, independent.Action, independent.ProcessRunID, 0, ""),
				independent.Audience, second.private, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			call, stop := context.WithTimeout(ctx, time.Second)
			started, err := d.PublisherRuntime(call, independent)
			stop()
			if err != nil || started.Epoch != 1 || started.LeaseExpiresAt == nil || started.LeaseExpiresAt.After(*second.ExpiresAt) {
				t.Fatal("identity wait excluded a sibling deployment publisher", err)
			}
			if strings.HasPrefix(outcome, "expire") {
				// after proving the row wait, spend the credential's remaining
				// entry-time budget on the operation's elapsed clock. wall time
				// also includes signing and scheduling before the operation began.
				until := signedAt.Add(publisherproof.AssertionLifetime).Truncate(time.Second)
				timer := time.NewTimer(until.Sub(request.Now))
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					t.Fatal(ctx.Err())
				}
			}
			if outcome == "revoke" {
				err = gate.Commit(ctx)
			} else {
				err = gate.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = awaitIntegrationResult(t, ctx, done)
			wantRows := 0
			if outcome == "rollback" {
				wantRows = 1
				if err != nil {
					t.Fatal("rolled-back revocation denied runtime start", err)
				}
			} else if err != ErrPublisherIdentity {
				t.Fatalf("runtime %s after waiting: want exact identity denial, got %v", outcome, err)
			}
			for _, table := range []string{"publisher_runtimes", "publisher_assertions", "deployment_publisher_leases"} {
				if table == "deployment_publisher_leases" {
					wantRows = 0
				}
				var rows int
				if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.`+table+` WHERE publisher_identity_id=$1`,
					first.ID).Scan(&rows); err != nil || rows != wantRows {
					t.Fatalf("%s retained a partial runtime transaction: rows=%d want=%d error=%v", table, rows, wantRows, err)
				}
			}
		})
	}
}
