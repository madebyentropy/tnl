package state

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/failure"
)

// previous controls can revoke the identity, but have no deployment
// membership for a disposable process.
func stagePreviousDeploymentRevocation(ctx context.Context, f deploymentRevocationRunFixture) (pgx.Tx, error) {
	return stagePreviousPublisherRevocation(ctx, f.database, servicePublicationFixture{
		service: ServiceRecord{TeamID: f.scope.TeamID}, publisher: f.replica.PublisherIdentity, now: f.now,
	}, "identity", f.owner)
}

func TestIntegrationDeploymentPublisherRevocationExcludesPreviousWriter(t *testing.T) {
	for _, machine := range []bool{false, true} {
		for _, order := range []string{"previous-commit", "previous-rollback", "current-first"} {
			t.Run(fmt.Sprintf("machine=%t/%s", machine, order), func(t *testing.T) {
				f := newDeploymentRevocationRunFixture(t, machine)
				d := f.database
				caller, trace := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				workers := newIntegrationWorkers(t, cancel)
				defer workers.stop()
				done := make(chan error, 1)
				startCurrent := func() {
					workers.Go(func() {
						done <- f.revoke(ctx, caller)
					})
				}
				if order == "current-first" {
					gate, err := d.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer rollbackTestTransaction(t, gate)
					if err := holdAuditWrites(ctx, gate,
						auditWriteOwner{TeamID: text(f.scope.TeamID)}); err != nil {
						t.Fatal(err)
					}
					startCurrent()
					pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
					previous := make(chan error, 1)
					workers.Go(func() {
						tx, err := stagePreviousDeploymentRevocation(ctx, f)
						if err == nil {
							err = tx.Commit(ctx)
							if err != nil {
								rollback(ctx, tx, "previous deployment revocation commit", &err)()
							}
						}
						previous <- err
					})
					waitForPostgresBlock(t, ctx, d, pid, previous)
					if err := gate.Commit(ctx); err != nil {
						t.Fatal(err)
					}
					if err := awaitIntegrationResult(t, ctx, previous); err != nil {
						t.Fatal("previous writer did not resume after current revocation", err)
					}
				} else {
					previous, err := stagePreviousDeploymentRevocation(ctx, f)
					if err != nil {
						t.Fatal(err)
					}
					defer rollbackTestTransaction(t, previous)
					startCurrent()
					waitForPostgresBlock(t, ctx, d, int32(previous.Conn().PgConn().PID()), done)
					if order == "previous-commit" {
						err = previous.Commit(ctx)
					} else {
						err = previous.Rollback(ctx)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := awaitIntegrationResult(t, ctx, done); err != nil {
					t.Fatal("current deployment revocation did not resume after previous writer", err)
				}
				if trace.begins.Load() != 1 {
					t.Fatal("ordinary authority waits consumed inventory retries", trace.begins.Load())
				}
				if err := caller.AuthorizeConnectorPeerWatch(ctx, f.run.ServiceID, f.run.RunID,
					f.run.RunNumber, f.run.Token, f.now); !failure.Only(err, ErrServiceAccess) {
					t.Fatal("overlapping writers retained affected service-run authority", err)
				}
				if _, err := caller.AssignedEnvironment(ctx, f.replica.Token, f.now); !failure.Only(err, ErrPublisherIdentity) {
					t.Fatal("overlapping writers retained assignment access", err)
				}
				workers.Wait()
			})
		}
	}
}
