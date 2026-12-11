package state

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationDeploymentPublisherRevocationFencesManagerCredentialWriters(t *testing.T) {
	for _, operation := range []string{"rotate", "grant", "identity"} {
		t.Run(operation, func(t *testing.T) {
			f := newDeploymentRevocationRunFixture(t, false)
			d := f.database
			request, private := managementRegistration(t, f.scope, f.now)
			credential, err := d.RegisterDeploymentCredential(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			manager := managementAccess(t, d, credential, private, f.now)
			scope := f.scope
			scope.ActorID, scope.AccessToken = "untrusted-actor", manager.Token
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate,
				auditWriteOwner{TeamID: text(scope.TeamID)}); err != nil {
				t.Fatal(err)
			}
			caller, _ := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				done <- caller.RevokeDeploymentPublisher(ctx, scope, f.replica.member.DeploymentID,
					f.replica.member.PublisherIdentityID, f.now)
			})
			pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			var replacement string
			var public publisherproof.PublicKey
			var newProof, currentProof string
			const audience = "https://control.example/v1/publisher-keys/rotate"
			if operation == "rotate" {
				var next publisherproof.PrivateKey
				public, next, err = publisherproof.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				replacement = mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
				newProof, err = publisherproof.Sign(credential.ClientID, replacement, credential.GrantID,
					audience, next, f.now)
				if err != nil {
					t.Fatal(err)
				}
				currentProof, err = publisherproof.Sign(credential.ClientID, credential.KeyID, credential.GrantID,
					publisherproof.RotationAudience(audience, replacement, public), private, f.now)
				if err != nil {
					t.Fatal(err)
				}
			}
			written := make(chan error, 1)
			workers.Go(func() {
				switch operation {
				case "rotate":
					written <- d.RotatePublisherKey(ctx, manager.Token, "", replacement, audience,
						public, newProof, currentProof, f.now)
				case "grant":
					written <- d.RevokePublisherGrant(ctx, scope.TeamID, credential.ClientID, credential.GrantID,
						f.scope.ActorID, f.now)
				case "identity":
					written <- d.RevokePublisherIdentity(ctx, scope.TeamID, credential.ClientID, f.scope.ActorID, f.now)
				}
			})
			writerPID := waitForPostgresBlock(t, ctx, d, pid, written)
			var query string
			if err := d.pool.QueryRow(ctx, `SELECT query FROM pg_stat_activity WHERE pid=$1`, writerPID).Scan(&query); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(query, "-- name: LockPublisherIdentity ") {
				t.Fatal("credential writer bypassed its required revocation authority fence", query)
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); err != nil {
				t.Fatal("later manager writer invalidated an earlier protected revocation", err)
			}
			if err := awaitIntegrationResult(t, ctx, written); err != nil {
				t.Fatal("manager credential writer failed after the shared observation completed", err)
			}
			if err := caller.AuthorizeConnectorPeerWatch(ctx, f.run.ServiceID, f.run.RunID,
				f.run.RunNumber, f.run.Token, f.now); !failure.Only(err, ErrServiceAccess) {
				t.Fatal("credential writer overlap retained the revoked target", err)
			}
			if operation == "rotate" {
				var retired bool
				if err := d.pool.QueryRow(ctx, `SELECT retired_at IS NOT NULL FROM control.publisher_identity_keys
					WHERE id=$1`, credential.KeyID).Scan(&retired); err != nil || !retired {
					t.Fatal("manager rotation did not retire its original key", retired, err)
				}
				if _, err := d.AuthenticatePublisherAccess(ctx, manager.Token, "", f.now); err != nil {
					t.Fatal("rotation changed the already issued token's bounded authority", err)
				}
			} else if _, err := d.AuthenticatePublisherAccess(ctx, manager.Token, "", f.now); !failure.Only(err, ErrPublisherIdentity) {
				t.Fatal("committed manager revocation retained its credential", err)
			}
			workers.Wait()
		})
	}
}
