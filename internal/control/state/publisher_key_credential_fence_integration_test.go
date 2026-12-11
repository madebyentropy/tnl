package state

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherKeyRotationFencesAdmissionWithoutTeamQueue(t *testing.T) {
	for _, fence := range []string{"previous-admission", "current-admission", "key"} {
		t.Run(fence, func(t *testing.T) {
			f := newDeploymentRevocationRunFixture(t, false)
			d := f.database
			request, private := managementRegistration(t, f.scope, f.now)
			request.Permissions = map[string][]string{"connect": {"db"}}
			credential, err := d.RegisterDeploymentCredential(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			manager := managementAccess(t, d, credential, private, f.now)
			base := servicePublicationFixture{database: d, service: ServiceRecord{ID: f.run.ServiceID, TeamID: f.scope.TeamID}}
			sibling := base.sibling(t, "key-rotation-sibling", f.now)
			sibling.start(t, "continuing", f.now)
			public, next, err := publisherproof.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			replacement := mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
			const audience = "https://control.example/v1/publisher-keys/rotate"
			proof, err := publisherproof.Sign(credential.ClientID, replacement, credential.GrantID, audience, next, f.now)
			if err != nil {
				t.Fatal(err)
			}
			current, err := publisherproof.Sign(credential.ClientID, credential.KeyID, credential.GrantID, publisherproof.RotationAudience(audience, replacement, public), private, f.now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if fence == "key" {
				if _, err := gate.Exec(ctx, `SELECT id FROM control.publisher_identity_keys WHERE id=$1 FOR SHARE`, credential.KeyID); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := lockServiceForRun(ctx, gate, f.run.ServiceID); err != nil {
					t.Fatal(err)
				}
				if fence == "current-admission" {
					if _, err := deploymentConnectAuthority(ctx, gate, credential.GrantID, credential.KeyID, f.run.ServiceID, f.now); err != nil {
						t.Fatal(err)
					}
				}
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				done <- d.RotatePublisherKey(ctx, manager.Token, "", replacement, audience, public, proof, current, f.now)
			})
			pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			progress := make(chan error, 1)
			workers.Go(func() {
				_, err := d.HeartbeatServiceRun(ctx, sibling.service.ID, sibling.run.RunID, sibling.run.Token, f.now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
				progress <- err
			})
			if blocked := observePublisherVisitorPolicyProgress(t, ctx, d, pid, progress); blocked != "" {
				t.Fatal("one credential's retirement queued an unrelated publisher", blocked)
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); err != nil {
				t.Fatal(err)
			}
			check, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, check)
			if err := lockServiceForRun(ctx, check, f.run.ServiceID); err != nil {
				t.Fatal(err)
			}
			if _, err := deploymentConnectAuthority(ctx, check, credential.GrantID, credential.KeyID, f.run.ServiceID, f.now); !errors.Is(err, ErrVisitorPermission) {
				t.Fatal("retired signing key still admitted a registered visitor", err)
			}
			if err := check.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := d.AuthenticatePublisherAccess(ctx, manager.Token, "", f.now); err != nil {
				t.Fatal("rotation revoked an already issued bounded access token", err)
			}
		})
	}
}

func TestIntegrationPublisherKeyRotationWaitPreservesRollbackAndOriginalDeadline(t *testing.T) {
	for _, completion := range []string{"cancel", "expire"} {
		t.Run(completion, func(t *testing.T) {
			d, now, actor, _ := newPublishRunPrerequisites(t)
			service, err := d.CreateServiceAt(t.Context(), actor.TeamID, actor.ActingIdentityID, "rotation-rollback", "rotation-rollback", ServicePlacement{}, now, ServiceMetadata{}, &ProjectServiceConfiguration{Target: "localhost:3000"})
			if err != nil {
				t.Fatal(err)
			}
			publisher, private := reviewPublisher(t, d, service, actor.ActingIdentityID, actor.MembershipID, 1, now)
			access := publisherAccess(t, d, publisher, private, "", now)
			if _, err := d.pool.Exec(t.Context(), `UPDATE control.publisher_access_tokens SET expires_at=$2 WHERE publisher_identity_id=$1`, publisher.ID, now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			public, next, err := publisherproof.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			replacement := mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
			const audience = "https://control.example/v1/publisher-keys/rotate"
			proof, err := publisherproof.Sign(publisher.ID, replacement, publisher.GrantID, audience, next, now)
			if err != nil {
				t.Fatal(err)
			}
			current, err := publisherproof.Sign(publisher.ID, publisher.KeyID, publisher.GrantID, publisherproof.RotationAudience(audience, replacement, public), private, now)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := func() string {
				t.Helper()
				var saved string
				if err := d.pool.QueryRow(t.Context(), `SELECT jsonb_build_array(
					(SELECT jsonb_agg(key ORDER BY id) FROM control.publisher_identity_keys key WHERE publisher_identity_id=$1),
					(SELECT jsonb_agg(assertion ORDER BY assertion_id) FROM control.publisher_assertions assertion WHERE publisher_identity_id=$1))::text`, publisher.ID).Scan(&saved); err != nil {
					t.Fatal(err)
				}
				return saved
			}
			before := snapshot()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err := gate.Exec(ctx, `SELECT id FROM control.publisher_identity_keys WHERE id=$1 FOR SHARE`, publisher.KeyID); err != nil {
				t.Fatal(err)
			}
			call, stop := context.WithCancel(ctx)
			defer stop()
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			entered := make(chan time.Time, 1)
			done := make(chan error, 1)
			workers.Go(func() {
				entered <- time.Now()
				done <- d.RotatePublisherKey(call, access.Token, "", replacement, audience, public, proof, current, now)
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			if completion == "cancel" {
				stop()
			} else {
				started := awaitIntegrationResult(t, ctx, entered)
				timer := time.NewTimer(time.Until(started.Add(time.Second + 50*time.Millisecond)))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if err := gate.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			err = awaitIntegrationResult(t, ctx, done)
			if completion == "cancel" {
				assertPublisherRevocationInterruption(t, err, context.Canceled)
				if IsUnavailable(err) {
					t.Fatal("rotation cancellation or cleanup failure became temporary overload", err)
				}
			} else if !failure.Only(err, ErrPublisherIdentity) {
				t.Fatal("rotation discarded its original credential deadline or independent failure", err)
			}
			if snapshot() != before {
				t.Fatal("failed rotation consumed proofs or changed signing keys")
			}
		})
	}
}
