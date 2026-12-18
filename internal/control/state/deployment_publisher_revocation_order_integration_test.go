package state

import (
	"context"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentPublisherRevocationOrdersManagerAndTargetFences(t *testing.T) {
	f := newDeploymentRevocationRunFixture(t, true)
	d := f.database
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := controlstatedb.New(gate).LockPublisherIdentity(ctx, f.manager); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	remove, revoke := make(chan error, 1), make(chan error, 1)
	workers.Go(func() { remove <- f.revoke(ctx, d) })
	pid := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), remove)
	// a manager removes its own environment, never the shared process.
	// even when blocked on its credential it holds only the service parent.
	if _, err := gate.Exec(ctx, `SELECT id FROM control.publisher_identities WHERE id=$1 FOR UPDATE NOWAIT`, f.replica.ID); err != nil {
		t.Fatal("environment removal locked the shared process", err)
	}
	workers.Go(func() {
		revoke <- d.RevokePublisherIdentity(ctx, f.scope.TeamID, f.replica.ID, f.owner, f.now)
	})
	waitForPostgresBlock(t, ctx, d, pid, revoke)
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, done := range []<-chan error{remove, revoke} {
		if err := awaitIntegrationResult(t, ctx, done); err != nil {
			t.Fatal("manager removal and administrator revocation did not settle", err)
		}
	}
	workers.Wait()
	var retired bool
	if err := d.pool.QueryRow(ctx, `SELECT e.deleted_at IS NOT NULL AND p.revoked_at IS NOT NULL
		AND r.closed_at IS NOT NULL FROM control.deployments e,control.publisher_identities p,control.service_runs r
		WHERE e.id=$1 AND p.id=$2 AND r.id=$3`, f.replica.EnvironmentID, f.replica.ID, f.run.RunID).Scan(&retired); err != nil || !retired {
		t.Fatal("overlapping operations left a live process or environment", err)
	}
}
