package state

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/testutil"
)

func TestIntegrationDeploymentPublisherRevocationRuntimeRole(t *testing.T) {
	for _, machine := range []bool{false, true} {
		for _, ordinary := range []bool{false, true} {
			for _, controls := range []int{1, 2} {
				t.Run(fmt.Sprintf("machine=%t/ordinary=%t/controls=%d", machine, ordinary, controls), func(t *testing.T) {
					f := newDeploymentRevocationRunFixture(t, machine)
					directURL := f.directURL
					config, err := parseDirectConfig(directURL)
					if err != nil {
						t.Fatal(err)
					}
					sqlDB := stdlib.OpenDB(*config)
					t.Cleanup(func() { _ = sqlDB.Close() })
					role := config.Database + "_runtime"
					runtimeURL := rollingMigrationRuntimeURL(t, sqlDB, directURL, role)
					if *workflowPooler {
						runtimeURL = testutil.PooledPostgresDatabaseRoleURL(t, runtimeURL)
					}
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					var beforeAudit int64
					if err := f.database.pool.QueryRow(ctx, `SELECT COALESCE(max(cursor),0) FROM control.service_audit_events
						WHERE team_id=$1`, f.scope.TeamID).Scan(&beforeAudit); err != nil {
						t.Fatal(err)
					}
					databases := make([]*Database, controls)
					for index := range databases {
						d, err := (PoolConfig{URL: runtimeURL, DisablePreparedStatements: ordinary}).Open(ctx,
							testStorageKey, "", naming.ManagedURLModeGenerated)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(d.Close)
						databases[index] = d
						var current string
						var canCreate bool
						if err := d.pool.QueryRow(ctx,
							`SELECT current_user,has_schema_privilege(current_user,'control','CREATE')`).Scan(&current, &canCreate); err != nil || current != role || canCreate {
							t.Fatal("revocation connection lost its runtime role or gained schema authority", err)
						}
					}
					workers := newIntegrationWorkers(t, cancel)
					defer workers.stop()
					done := make(chan error, 2)
					for index := range cap(done) {
						workers.Go(func() {
							done <- f.revoke(ctx, databases[index%controls])
						})
					}
					var removed int
					for range cap(done) {
						if err := awaitIntegrationResult(t, ctx, done); machine && failure.Only(err, ErrDeploymentNotFound) {
							removed++
						} else if err != nil {
							t.Fatal("runtime role could not commit or repeat deployment revocation", err)
						}
					}
					if machine && removed != 1 {
						t.Fatal("expected one committed deletion and one missing environment", removed)
					}
					if err := databases[0].AuthorizeConnectorPeerWatch(ctx, f.run.ServiceID, f.run.RunID,
						f.run.RunNumber, f.run.Token, f.now); !failure.Only(err, ErrServiceAccess) {
						t.Fatal("runtime role left the revoked service run authorized", err)
					}
					if _, err := databases[0].AssignedEnvironment(ctx, f.replica.Token, f.now); !failure.Only(err, ErrPublisherIdentity) {
						t.Fatal("runtime role retained revoked assignment access", err)
					}
					publisher, actor, event := f.replica.ID, f.owner, "publisher.revoke"
					if machine {
						publisher, actor, event = f.manager, "", "deployment.update"
					}
					var count, unpublished, misattributed int
					if err := databases[0].pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE cursor IS NULL),
						count(*) FILTER(WHERE COALESCE(actor_identity_id,'')<>$2 OR publisher_identity_id IS DISTINCT FROM $1)
						FROM control.service_audit_events WHERE service_id=$3 AND event_type=$4 AND (cursor>$5 OR cursor IS NULL)`,
						publisher, actor, f.run.ServiceID, event, beforeAudit).Scan(&count, &unpublished, &misattributed); err != nil || count == 0 || unpublished != 0 || misattributed != 0 {
						t.Fatal("missing, unpublished or misattributed revocation audit", count, unpublished, misattributed, err)
					}
					workers.Wait()
					t.Logf("runtime_role_verified=true schema_create_allowed=false machine=%t controls=%d ordinary=%t transaction_pooler=%t",
						machine, controls, ordinary, *workflowPooler)
				})
			}
		}
	}
}
