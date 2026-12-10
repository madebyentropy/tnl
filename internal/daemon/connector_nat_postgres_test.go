package daemon

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func runConnectorNATPostgres(t *testing.T, ctx context.Context, scenario connectorNATScenario, address string, network *connectorNATNetwork) {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig("postgres://postgres:disposable-target-only@localhost/postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	config.Host, config.Port = host, uint16(number)
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := connection.Close(cleanup); err != nil {
			t.Error(err)
		}
	}()
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transaction.Exec(ctx, "CREATE TEMP TABLE nat_proof(value integer PRIMARY KEY); SET LOCAL tnl.nat_marker='retained'; SET application_name='nat-proof'"); err != nil {
		t.Fatal(err)
	}
	var originalPID int32
	var originalTransaction int64
	if err := transaction.QueryRow(ctx, "SELECT pg_backend_pid(),txid_current()").Scan(&originalPID, &originalTransaction); err != nil {
		t.Fatal(err)
	}
	step := 0
	check := func() {
		t.Helper()
		deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		step++
		if _, err := transaction.Exec(deadline, "INSERT INTO nat_proof VALUES($1)", step); err != nil {
			t.Fatal("retained transaction insert", err)
		}
		var pid int32
		var identity int64
		var count int
		var marker, application string
		if err := transaction.QueryRow(deadline, "SELECT pg_backend_pid(),txid_current(),current_setting('tnl.nat_marker'),current_setting('application_name'),count(*) FROM nat_proof").Scan(&pid, &identity, &marker, &application, &count); err != nil {
			t.Fatal("retained transaction query", err)
		}
		if pid != originalPID || identity != originalTransaction || count != step || marker != "retained" || application != "nat-proof" {
			t.Fatal("network change replaced the PostgreSQL backend, transaction, temporary table, or session settings")
		}
	}
	check()
	network.apply(t, ctx, "relay-restore")
	connectorNATWaitPath(t, ctx, true, check)
	connectorNATDirectOnly(t, ctx, scenario, network, check)
	if scenario.Quality != "" {
		connectorNATQuality(t, ctx, scenario, network, check)
	}
	network.apply(t, ctx, "block")
	check()
	connectorNATWaitPath(t, ctx, false, check)
	network.apply(t, ctx, "restore")
	connectorNATRestoreDirect(t, ctx, scenario, network, check)
	connectorNATDirectOnly(t, ctx, scenario, network, check)
	beforeMapping := connectorNATDirectVisits(t)
	network.apply(t, ctx, "mapping")
	check()
	connectorNATRestoreDirect(t, ctx, scenario, network, check, beforeMapping)
	connectorNATDirectOnly(t, ctx, scenario, network, check)
	network.apply(t, ctx, "startup-block")
	check()
	connectorNATWaitPath(t, ctx, false, check)
	if err := transaction.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := connection.QueryRow(ctx, "SELECT count(*) FROM nat_proof").Scan(&count); err != nil || count != step {
		t.Fatal("temporary table did not survive commit", err)
	}
	t.Logf("PostgreSQL retained one backend, transaction, temporary table and settings across %d checks", step)
}
