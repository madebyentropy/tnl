package daemon

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func openConnectorNATPostgres(t *testing.T, ctx context.Context, address string) (*postgresContinuityProbe, func()) {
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
	closePostgres := sync.OnceFunc(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := connection.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(closePostgres)
	return newPostgresContinuityProbe(t, ctx, connection), closePostgres
}

func runConnectorNATPostgres(t *testing.T, ctx context.Context, scenario connectorNATScenario, address string, network *connectorNATNetwork) {
	t.Helper()
	probe, closePostgres := openConnectorNATPostgres(t, ctx, address)
	defer closePostgres()
	check := func() { t.Helper(); probe.check(t, ctx) }
	check()
	if scenario.Exercise != "" {
		if scenario.Exercise == "handoff" {
			// keep peer UDP blocked so direct delivery cannot hide a failed
			// source-IP change on the relay connections.
			for _, action := range []string{"uplink-away", "uplink-home"} {
				network.apply(t, ctx, action)
				network.progress(t, ctx, action, 35*time.Second, check)
				network.apply(t, ctx, action+"-check")
			}
		}
		network.apply(t, ctx, "relay-restore")
		connectorNATRestoreDirect(t, ctx, scenario, network, check)
		connectorNATDirectOnly(t, ctx, scenario, network, check)
		if scenario.Exercise != "handoff" {
			network.exercise(t, ctx, scenario, check)
		}
		probe.commit(t, ctx)
		t.Logf("retained PostgreSQL transaction through %s and commit: %d checks", scenario.Exercise, probe.steps)
		return
	}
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
	probe.commit(t, ctx)
	t.Logf("PostgreSQL retained one backend, transaction, temporary table and settings across %d checks", probe.steps)
}
