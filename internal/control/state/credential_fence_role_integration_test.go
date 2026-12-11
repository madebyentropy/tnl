package state

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
)

func TestIntegrationCredentialFenceRuntimeRole(t *testing.T) {
	for _, ordinary := range []bool{false, true} {
		for _, controls := range []int{1, 2} {
			t.Run(fmt.Sprintf("ordinary=%t/controls=%d", ordinary, controls), func(t *testing.T) {
				owner, exchange, session, independent, key, now := credentialFenceWorkloads(t)
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				var actor string
				if err := owner.pool.QueryRow(ctx, `SELECT created_by_identity_id FROM control.services WHERE id=$1`, session.ServiceIDs[0]).Scan(&actor); err != nil {
					t.Fatal(err)
				}
				request, private := managementRegistration(t, DeploymentScope{TeamID: session.TeamID, ProjectKey: session.ProjectKey, ActorID: actor}, now)
				request.Permissions = map[string][]string{"connect": {"api", "db"}}
				credential, err := owner.RegisterDeploymentCredential(ctx, request)
				if err != nil {
					t.Fatal(err)
				}
				access := managementAccess(t, owner, credential, private, now)
				if err := owner.PrepareVisitorSigningKeys(ctx, testVisitorIssuer, now); err != nil {
					t.Fatal(err)
				}
				config := owner.pool.Config().ConnConfig.Copy()
				sqlDB := stdlib.OpenDB(*config)
				t.Cleanup(func() { _ = sqlDB.Close() })
				role := "credential_runtime_" + rand.Text()
				runtimeURL := rollingMigrationRuntimeURL(t, sqlDB, owner.pool.Config().ConnString(), role)
				// serving uses only its runtime grants, not trigger-private tables.
				name := pgx.Identifier{role}.Sanitize()
				for _, revoke := range []string{
					`REVOKE ALL ON control.pending_change_publications FROM `,
					`REVOKE INSERT,UPDATE,DELETE ON control.read_dependency_versions,control.registered_key_watch_versions FROM `,
				} {
					if _, err := sqlDB.ExecContext(ctx, revoke+name); err != nil {
						t.Fatal(err)
					}
				}
				if *workflowPooler {
					runtimeURL = testutil.PooledPostgresDatabaseRoleURL(t, runtimeURL)
					// only the harness owner can inspect the admin console.
					// credential operations below retain the runtime login.
					pooler, err := (PoolConfig{URL: testutil.PooledPostgresDatabaseURL(t, runtimeURL)}).
						Open(ctx, testStorageKey, "", owner.managedURLMode)
					if err != nil {
						t.Fatal(err)
					}
					settings := pooler.poolerDiagnostics(ctx)
					pooler.Close()
					if settings.Error != "" || settings.Settings["pool_mode"] != "transaction" {
						t.Fatal("credential workload did not use transaction pooling", settings.Error)
					}
				}
				callers := make([]*Database, controls)
				for index := range callers {
					caller, err := (PoolConfig{URL: runtimeURL, DisablePreparedStatements: ordinary}).Open(ctx, testStorageKey, "", owner.managedURLMode)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(caller.Close)
					callers[index] = caller
					var user string
					var schemaWriter bool
					if err := caller.pool.QueryRow(ctx, `SELECT current_user,has_schema_privilege(current_user,'control','CREATE')`).Scan(&user, &schemaWriter); err != nil || user != role || schemaWriter {
						t.Fatal("credential workload did not use its authenticated runtime login", user, schemaWriter, err)
					}
				}
				// the absent nonce/execution must converge through both serving pools.
				exchange.PublicKey = key.Public().(ed25519.PublicKey)
				exchange.Nonce = rand.Text()
				github := *exchange.Execution.GitHub
				github.RunID, github.CheckRunID, github.JTI = "777", "888", "runtime-assertion"
				exchange.Execution.GitHub = &github
				signWorkloadRequest(&exchange, key)
				workers := newIntegrationWorkers(t, cancel)
				defer workers.stop()
				results := make(chan WorkloadSession, 2)
				done := make(chan error, 2)
				for _, caller := range []*Database{callers[0], callers[controls-1]} {
					workers.Go(func() {
						result, err := caller.ExchangeWorkload(ctx, exchange, now)
						results <- result
						done <- err
					})
				}
				for range 2 {
					if err := awaitIntegrationResult(t, ctx, done); err != nil {
						t.Fatal("runtime role could not exchange a workload credential", err)
					}
				}
				first, second := <-results, <-results
				if first.ID != second.ID || first.Credential != second.Credential || !first.LeaseExpiresAt.Equal(second.LeaseExpiresAt) {
					t.Fatal("serving pools disagreed on an exact workload exchange")
				}
				if _, err := callers[controls-1].RenewWorkloadSession(ctx, independent.ID, independent.Credential, signWorkloadRenewal(independent, key), now.Add(31*time.Second)); err != nil {
					t.Fatal("runtime role could not renew an independent workload", err)
				}
				scope := visitorscope.Scope{Kind: visitorscope.Service, ID: session.ServiceIDs[0]}
				for _, source := range []VisitorTokenSource{WorkloadTokenSource{Credential: first.Credential}, RegisteredKeyTokenSource{Credential: access.Token}} {
					if _, err := callers[0].IssueVisitorToken(ctx, testVisitorIssuer, scope, source, now); err != nil {
						t.Fatal("runtime role could not issue through an exact credential fence", err)
					}
				}
				if err := callers[controls-1].RevokeWorkloadSession(ctx, first.ID, first.Credential, now); err != nil {
					t.Fatal("runtime role could not revoke its exact session", err)
				}
				if _, err := callers[0].CheckWorkloadService(ctx, first.Credential, scope.ID, now); !errors.Is(err, ErrWorkloadDenied) {
					t.Fatal("another serving pool retained the revoked workload", err)
				}
				public, next, err := publisherproof.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				replacement := mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
				const audience = "https://control.example/v1/publisher-keys/rotate"
				proof, err := publisherproof.Sign(credential.ClientID, replacement, credential.GrantID, audience, next, now)
				if err != nil {
					t.Fatal(err)
				}
				current, err := publisherproof.Sign(credential.ClientID, credential.KeyID, credential.GrantID, publisherproof.RotationAudience(audience, replacement, public), private, now)
				if err != nil {
					t.Fatal(err)
				}
				if err := callers[0].RotatePublisherKey(ctx, access.Token, "", replacement, audience, public, proof, current, now); err != nil {
					t.Fatal("runtime role could not rotate through its parent cursor and key fence", err)
				}
				if _, err := callers[controls-1].IssueVisitorToken(ctx, testVisitorIssuer, scope, RegisteredKeyTokenSource{Credential: access.Token}, now); !errors.Is(err, ErrVisitorPermission) {
					t.Fatal("another serving pool admitted the retired signing key", err)
				}
				assertion, err := publisherproof.Sign(credential.ClientID, replacement, credential.GrantID, publisherTestAudience, next, now)
				if err != nil {
					t.Fatal(err)
				}
				replacementAccess, err := callers[controls-1].ExchangePublisherAssertion(ctx, credential.ClientID, credential.GrantID, publisherTestAudience, assertion, "", now)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := callers[0].IssueVisitorToken(ctx, testVisitorIssuer, scope, RegisteredKeyTokenSource{Credential: replacementAccess.Token}, now); err != nil {
					t.Fatal("replacement signing key could not use its unchanged exact grant", err)
				}
				t.Logf("runtime_role_verified=true schema_create_allowed=false controls=%d ordinary=%t transaction_pooler=%t", controls, ordinary, *workflowPooler)
			})
		}
	}
}
