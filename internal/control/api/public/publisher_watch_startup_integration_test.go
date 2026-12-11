package public

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationPublisherWatchHTTPDuringSiblingStartup(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	url := testutil.NewDisposablePostgresDatabaseURL(t, "watch_startup_http")
	if err := controlstate.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	d, err := controlstate.Open(ctx, url, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	inspect, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inspect.Close(context.Background()) })
	owner, err := controltest.Session(ctx, d, "example.test", time.Hour, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	member, actor := owner.Identity.Memberships[0], owner.Identity.Identity.ID
	metadata := controlstate.ServiceMetadata{Protocol: "tcp", PublisherPool: true}
	service, err := d.CreateServiceAt(ctx, member.TeamID, actor, "watch", "watch", controlstate.ServicePlacement{}, time.Now(),
		metadata, &controlstate.ProjectServiceConfiguration{Protocol: "tcp", Target: "localhost:5432"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"watch-a", "watch-b"} {
		run, err := opaqueid.New(opaqueid.RelayRunPrefix)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.RegisterRelay(ctx, controlstate.RelayRegistration{RelayServiceID: name, RelayID: name,
			RelayRunID: run, ProtocolVersion: 1, RelayAddress: name + ".example.test:443", TLSServerName: name + ".example.test",
			ConnectorAddress: name + ".example.test:443", ConnectorTLSServerName: name + ".example.test",
			InternalRelayAddress: "127.0.0.1:8443", ConnectionCapacity: 128, StreamCapacity: 64}, time.Now(), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	enroll := func(index int) controlstate.PublisherIdentity {
		t.Helper()
		enrollment, err := d.IssuePublisherEnrollment(ctx, controlstate.CreatePublisherEnrollmentRequest{
			Scope: controlstate.PublisherScope{TeamID: member.TeamID, Kind: "service", ServiceID: service.ID},
			Name:  fmt.Sprintf("watch-%d", index), Kind: "installed", EditorID: actor,
			EditorMembershipID: member.ID, PolicyRevision: uint64(member.PolicyRevision), Now: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		public, _, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publisher, err := d.RedeemPublisherEnrollment(ctx, enrollment.Key, public, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return publisher
	}
	const total = maxPublisherWatchRuns
	publishers := make([]controlstate.PublisherIdentity, total+1)
	subscriptions := make([]controlv1.PublisherWatchRun, total)
	for index := range publishers {
		publishers[index] = enroll(index)
		if index == total {
			continue
		}
		prepared, err := d.PrepareServiceRun(ctx, service.ID, publishers[index], fmt.Sprintf("run-%d", index), time.Now(),
			controlstate.ServiceRunRequest{Metadata: service.ServiceMetadata})
		if err != nil {
			t.Fatal(err)
		}
		run, err := d.StartServiceRun(ctx, service.ID, prepared.RunID, prepared.RunNumber, publishers[index], time.Now())
		if err != nil {
			t.Fatal(err)
		}
		subscriptions[index] = controlv1.PublisherWatchRun{
			ServiceId: service.ID, ServiceRunId: run.RunID, RunNumber: run.RunNumber, RunToken: run.Token,
		}
	}
	// activity reads use a separate autocommit connection; PostgreSQL caches
	// pg_stat_activity snapshots inside the row holder's transaction.
	holder, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close(context.Background()) })
	gate, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(context.Background()) }()
	if _, err := gate.Exec(ctx, `SELECT id FROM control.publisher_identities WHERE id=$1 FOR UPDATE`, publishers[total].ID); err != nil {
		t.Fatal(err)
	}
	prepared := make(chan error, 1)
	workers.Go(func() {
		_, err := d.PrepareServiceRun(ctx, service.ID, publishers[total], "blocked-sibling", time.Now(),
			controlstate.ServiceRunRequest{Metadata: service.ServiceMetadata})
		prepared <- err
	})
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for blocked := false; !blocked; {
		if err := inspect.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
			WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '-- name: PrepareServiceRun%')`,
			int32(holder.PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			select {
			case <-tick.C:
			case err := <-prepared:
				t.Fatal("preparation did not reach its publisher row", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	client, comparisons, watchDatabase := newConnectorPeerWatchFixture(t, url)
	type reply struct {
		changes []controlv1.PublisherWatchChange
		err     error
	}
	begin := func(call context.Context, runs []controlv1.PublisherWatchRun) <-chan reply {
		result := make(chan reply, 1)
		workers.Go(func() {
			changes, err := client.WatchPublisherRuns(call, runs)
			result <- reply{changes, err}
		})
		return result
	}
	await := func(result <-chan reply) []controlv1.PublisherWatchChange {
		t.Helper()
		select {
		case got := <-result:
			if got.err != nil {
				t.Fatal("real watch HTTP request failed", got.err)
			}
			return got.changes
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil
		}
	}
	// independent HTTP requests and a multi-run request use the real worker,
	// real three-second authorization/recheck budgets, and one serving pool.
	independent := make([]<-chan reply, total)
	for index, run := range subscriptions {
		independent[index] = begin(ctx, []controlv1.PublisherWatchRun{run})
	}
	for _, result := range independent {
		if changes := await(result); len(changes) != 1 || changes[0].ConnectorRevision < 0 {
			t.Fatal("independent watch lost its exact run", changes)
		}
	}
	// collect only the full batch, including its comparison and rechecks.
	// these local timings do not reproduce production pool or network waits.
	metrics := observability.New("control")
	t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })
	watchDatabase.Instrument(metrics)
	before := watchDatabase.PoolStats()
	started := time.Now()
	changes := await(begin(ctx, subscriptions))
	elapsed := time.Since(started)
	after := watchDatabase.PoolStats()
	t.Logf("full HTTP batch: runs=%d changes=%d elapsed=%s pool_acquisitions=%d pool_acquire_elapsed=%s canceled_acquisitions=%d borrowed_after=%d",
		total, len(changes), elapsed, after.AcquireCount()-before.AcquireCount(),
		after.AcquireDuration()-before.AcquireDuration(), after.CanceledAcquireCount()-before.CanceledAcquireCount(), after.AcquiredConns())
	export := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(export, httptest.NewRequest("GET", "/metrics", nil))
	if export.Code != 200 {
		t.Fatal("batch metrics export", export.Code)
	}
	families, err := observability.ParseMetrics(export.Body)
	if err != nil {
		t.Fatal("batch metrics decode", err)
	}
	for _, family := range families {
		if family.GetName() != "tnl_database_query_duration_seconds" {
			continue
		}
		for _, metric := range family.Metric {
			labels := make(map[string]string)
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			t.Logf("full HTTP batch SQL: operation=%s outcome=%s calls=%d elapsed_seconds=%.6f",
				labels["tnl_operation"], labels["tnl_outcome"], metric.GetHistogram().GetSampleCount(), metric.GetHistogram().GetSampleSum())
		}
	}
	if len(changes) != total {
		t.Fatal("batched watch omitted runs", len(changes))
	}
	for index := range subscriptions {
		for _, change := range changes {
			if change.ServiceRunId == subscriptions[index].ServiceRunId {
				subscriptions[index].ConnectorRevision = new(change.ConnectorRevision)
				subscriptions[index].PolicyBookmark = new(change.PolicyBookmark)
			}
		}
	}
	waitForComparison := func(runs []controlv1.PublisherWatchRun) {
		t.Helper()
		for {
			select {
			case check := <-comparisons:
				if len(check.scopes) == len(runs) && slices.ContainsFunc(check.scopes, func(scope controlstate.ConnectorPeerWatchVersion) bool {
					return scope.RunID == runs[0].ServiceRunId && scope.PolicyBookmark == *runs[0].PolicyBookmark
				}) {
					if check.borrowed != 0 {
						t.Fatal("quiet HTTP watch retained database connections", check.borrowed)
					}
					return
				}
			case <-ctx.Done():
				t.Fatal("HTTP wait did not enter comparison", ctx.Err())
			}
		}
	}
	quiet := begin(ctx, subscriptions)
	waitForComparison(subscriptions)
	if changes := await(quiet); len(changes) != 0 {
		t.Fatal("quiet long poll invented a change", changes)
	}
	select {
	case err := <-prepared:
		t.Fatal("quiet watch released the sibling's foreign-key wait", err)
	default:
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-prepared; err != nil {
		t.Fatal("sibling preparation failed after release", err)
	}
	// reconnect with the same bookmark, then revoke on the other control.
	// an open wait grants nothing and must return the exact run's denial.
	open := begin(ctx, subscriptions)
	waitForComparison(subscriptions)
	if err := d.RevokePublisherIdentity(ctx, member.TeamID, publishers[0].ID, actor, time.Now()); err != nil {
		t.Fatal(err)
	}
	changes = await(open)
	if !slices.ContainsFunc(changes, func(change controlv1.PublisherWatchChange) bool {
		return change.ServiceRunId == subscriptions[0].ServiceRunId && change.ConnectorRevision == -1 && change.PolicyBookmark == ""
	}) {
		t.Fatal("open HTTP watch missed revocation", changes)
	}
	// cancellation is joined before the HTTP server and watch worker stop.
	call, stop := context.WithCancel(ctx)
	canceled := begin(call, subscriptions[1:2])
	waitForComparison(subscriptions[1:2])
	stop()
	select {
	case result := <-canceled:
		if !errors.Is(result.err, context.Canceled) {
			t.Fatal("HTTP cancellation lost its cause", result.err)
		}
	case <-ctx.Done():
		t.Fatal("canceled request did not join", ctx.Err())
	}
	for _, publisher := range publishers {
		if err := d.RevokePublisherIdentity(ctx, member.TeamID, publisher.ID, actor, time.Now()); err != nil {
			t.Error("publisher cleanup", err)
		}
	}
	var live int
	if err := inspect.QueryRow(ctx, `SELECT count(*) FROM control.service_runs WHERE service_id=$1 AND closed_at IS NULL`,
		service.ID).Scan(&live); err != nil || live != 0 {
		t.Fatal("HTTP workflow left active runs", live, err)
	}
}
