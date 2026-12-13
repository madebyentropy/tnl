package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// the caller owns the already-open application connection and its network faults.
// every check uses the original transaction; this probe never reconnects.
type postgresContinuityProbe struct {
	connection  *pgx.Conn
	transaction pgx.Tx
	pid         int32
	txid        int64
	steps       int
}

func newPostgresContinuityProbe(t *testing.T, ctx context.Context, connection *pgx.Conn) *postgresContinuityProbe {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal("begin continuity transaction", err)
	}
	probe := &postgresContinuityProbe{connection: connection, transaction: transaction}
	if _, err := transaction.Exec(ctx, "CREATE TEMP TABLE continuity_proof(value integer PRIMARY KEY); SET LOCAL tnl.continuity_marker='retained'; SET application_name='continuity-proof'"); err != nil {
		t.Fatal("prepare continuity state", err)
	}
	if err := transaction.QueryRow(ctx, "SELECT pg_backend_pid(),txid_current()").Scan(&probe.pid, &probe.txid); err != nil {
		t.Fatal("read original PostgreSQL identity", err)
	}
	return probe
}

func (p *postgresContinuityProbe) check(t *testing.T, ctx context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	p.steps++
	if _, err := p.transaction.Exec(ctx, "INSERT INTO continuity_proof VALUES($1)", p.steps); err != nil {
		t.Fatal("retained transaction insert", err)
	}
	var pid int32
	var txid int64
	var count, sum int
	var marker, application string
	if err := p.transaction.QueryRow(ctx, "SELECT pg_backend_pid(),txid_current(),current_setting('tnl.continuity_marker'),current_setting('application_name'),count(*),sum(value) FROM continuity_proof").
		Scan(&pid, &txid, &marker, &application, &count, &sum); err != nil {
		t.Fatal("retained transaction query", err)
	}
	if pid != p.pid || txid != p.txid || count != p.steps || sum != p.steps*(p.steps+1)/2 || marker != "retained" || application != "continuity-proof" {
		t.Fatal("delivery change replaced or replayed the PostgreSQL backend, transaction, temporary rows, or session settings")
	}
}

func (p *postgresContinuityProbe) commit(t *testing.T, ctx context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := p.transaction.Commit(ctx); err != nil {
		t.Fatal("commit retained transaction", err)
	}
	var pid int32
	var count, sum int
	var application string
	if err := p.connection.QueryRow(ctx, "SELECT pg_backend_pid(),current_setting('application_name'),count(*),sum(value) FROM continuity_proof").
		Scan(&pid, &application, &count, &sum); err != nil {
		t.Fatal("read retained state after commit", err)
	}
	if pid != p.pid || count != p.steps || sum != p.steps*(p.steps+1)/2 || application != "continuity-proof" {
		t.Fatal("PostgreSQL backend, temporary rows, or session setting changed after commit")
	}
}
