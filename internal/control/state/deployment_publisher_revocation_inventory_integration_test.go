package state

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
)

func TestIntegrationDeploymentPublisherRevocationRechecksPublicationInventory(t *testing.T) {
	for _, machine := range []bool{false, true} {
		t.Run(fmt.Sprintf("machine=%t", machine), func(t *testing.T) {
			f := newDeploymentRevocationRunFixture(t, machine, "db", "web")
			d := f.database
			var assignment DeploymentPublisherServiceAssignment
			for _, selected := range f.replica.Services {
				if selected.Service == "web" {
					assignment = selected
				}
			}
			if assignment.ServiceID == "" {
				t.Fatal("fixture did not capture its second service")
			}
			access := f.replica.PublisherAccess
			caller, trace := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if err := holdAuditWrites(ctx, gate,
				auditWriteOwner{TeamID: text(f.scope.TeamID)}); err != nil {
				t.Fatal(err)
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			prepared, revoked := make(chan error, 1), make(chan error, 1)
			var preparation ServiceRunPreparation
			workers.Go(func() {
				var err error
				preparation, err = d.PrepareServiceRun(ctx, assignment.ServiceID, access.PublisherIdentity,
					"concurrent-deployment-parent", f.now, ServiceRunRequest{Metadata: ServiceMetadata{
						Protocol: assignment.Configuration.Protocol, PublisherPool: true, TrustRevision: assignment.TrustRevision,
					}})
				prepared <- err
			})
			gatePID := int32(gate.Conn().PgConn().PID())
			preparePID := waitForPostgresBlock(t, ctx, d, gatePID, prepared)
			workers.Go(func() {
				revoked <- f.revoke(ctx, caller)
			})
			revokePID := waitForSiblingRevocationBlock(t, ctx, d, gatePID, preparePID, revoked)
			var query string
			if err := d.pool.QueryRow(ctx, `SELECT query FROM pg_stat_activity WHERE pid=$1`, revokePID).Scan(&query); err != nil {
				t.Fatal(err)
			}
			// deletion locks the environment's service parents directly. an
			// identity revocation observes new parents at the publisher fence.
			if !machine && !strings.HasPrefix(query, "-- name: LockPublisherIdentity ") || trace.begins.Load() != 1 {
				t.Fatal("unexpected revocation wait", query, trace.begins.Load())
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, prepared); err != nil {
				t.Fatal("deployment revocation broke the earlier admitted preparation", err)
			}
			if err := awaitIntegrationResult(t, ctx, revoked); err != nil {
				t.Fatal("deployment revocation did not settle the fresh inventory", err)
			}
			attempts := trace.begins.Load()
			if machine && attempts != 1 || !machine && attempts != 2 {
				t.Fatal("deployment revocation missed or unnecessarily repeated its changed inventory", attempts)
			}
			for _, run := range []string{f.run.RunID, preparation.RunID} {
				var closed bool
				if err := d.pool.QueryRow(ctx, `SELECT closed_at IS NOT NULL FROM control.service_runs WHERE id=$1`,
					run).Scan(&closed); err != nil || !closed {
					t.Fatal("deployment revocation left an old or concurrent service run open", closed, err)
				}
			}
			if _, err := caller.StartServiceRun(ctx, assignment.ServiceID, preparation.RunID, preparation.RunNumber,
				access.PublisherIdentity, f.now); !failure.Only(err, ErrServiceAccess) {
				t.Fatal("revoked deployment publisher started its concurrent preparation", err)
			}
			workers.Wait()
			t.Logf("machine=%t transaction_attempts=%d", machine, attempts)
		})
	}
}
