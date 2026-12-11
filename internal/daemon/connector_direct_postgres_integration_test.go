package daemon

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/peer"
)

func TestIntegrationConnectorDirectRetainsPostgresTransaction(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	f := newConnectorDirectFixture(t)
	database, err := pgx.ParseConfig(f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort(database.Host, strconv.Itoa(int(database.Port)))
	observations := connectorDirectObservations(t)
	sockets, packets := connectorDirectSockets(t, f, nil)
	packets[0].blockDirect.Store(true)
	prepared := startConnectorDirectRuntime(t, f, target, sockets, connectorDirectOptions(observations), pathselection.PreferDirect)
	defer prepared.stop()
	host, port, err := net.SplitHostPort(prepared.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	database.Host, database.Port, database.TLSConfig, database.Fallbacks = host, uint16(number), nil, nil
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	connection, err := pgx.ConnectConfig(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close(context.Background()) }()
	probe := newPostgresContinuityProbe(t, ctx, connection)
	before := readRebindingObservation(t, f, prepared.service.Id)
	check := func() { t.Helper(); probe.check(t, ctx) }
	check()
	if packets[0].directDataSent.Load() != 0 || packets[0].directDataRead.Load() != 0 {
		t.Fatal("PostgreSQL startup bypassed the blocked direct path")
	}
	packets[0].blockDirect.Store(false)
	waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
	connectorDirectOnly(t, packets, check)
	packets[0].blockDirect.Store(true)
	check()
	waitConnectorDirectState(t, observations, peer.ConnectivityRelay)
	check()
	packets[0].blockDirect.Store(false)
	waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
	connectorDirectOnly(t, packets, check)
	probe.commit(t, ctx)
	assertConnectorDirectOwner(t, f, prepared, before, false)
}
