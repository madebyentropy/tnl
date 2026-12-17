package daemon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type handoffProtection struct{ visitors atomic.Int32 }

func (p *handoffProtection) Acquire(context.Context) (func(), error) {
	p.visitors.Add(1)
	return func() { p.visitors.Add(-1) }, nil
}

func pairedRuntime(t *testing.T, f *privateSeparatedFixture) (deployment.HostPairing, deployment.IntegrationRuntime) {
	return pairedRuntimeAt(t, f, filepath.Join(t.TempDir(), "state"))
}

func pairedRuntimeAt(t *testing.T, f *privateSeparatedFixture, root string) (deployment.HostPairing, deployment.IntegrationRuntime) {
	t.Helper()
	ctx := t.Context()
	origin := f.controlConfig.ControlOrigin()
	client := &http.Client{Transport: f.publicHTTP.Transport}
	host := deployment.Host{StateDir: root, Name: "office", HTTPClient: client}
	pair, err := host.Pair(ctx, origin, f.identity.teamID, "")
	if err != nil {
		t.Fatal("report host", err)
	}
	review, err := f.identity.routes.GetIntegrationSetup(ctx, pair.Team, pair.Setup.Reference)
	if err != nil || review.RuntimeIdentity != pair.Fingerprint {
		t.Fatal("host fingerprint does not match", err)
	}
	person, err := f.identity.authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.database.ApproveIntegration(ctx, pair.Team, person.Identity.Id, pair.Setup.Reference, time.Now()); err != nil {
		t.Fatal("approve host", err)
	}
	if again, err := host.Pair(ctx, origin, pair.Team, ""); err != nil || again.Setup.Reference != pair.Setup.Reference {
		t.Fatal("repeat pairing did not recover the same installation", err)
	}
	runtime, err := host.Runtime(ctx, deployment.HostCertificates{})
	if err != nil {
		t.Fatal(err)
	}
	runtime.RelayQUIC, runtime.RelayWebSocket = f.connectors()
	return pair, runtime
}

func assignedPostgres(t *testing.T, f *privateSeparatedFixture, target string) (controlv1.Service, deployment.IntegrationRuntime) {
	t.Helper()
	ctx := t.Context()
	pair, runtime := pairedRuntime(t, f)
	applied, err := f.identity.routes.ApplyProjectConfiguration(ctx, "handoff", controlv1.ApplyProjectConfigurationRequest{
		TeamId: pair.Team, Source: &testProjectSource, Deployment: "production", Via: &pair.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"db": controlv1.Postgres},
		Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Webhooks: map[string]controlv1.ProjectWebhook{},
			Services: map[string]controlv1.ProjectServiceConfiguration{"db": {Protocol: new(controlv1.Postgres), Target: target, Access: &controlv1.ProjectServiceAccess{Team: true}}}},
	})
	if err != nil || len(applied.Services) != 1 || applied.Services[0].ServiceId == nil || applied.AssignmentId == nil {
		t.Fatal("assign host", err)
	}
	service, err := f.identity.routes.GetService(ctx, *applied.Services[0].ServiceId)
	if err != nil || !service.PublisherPool {
		t.Fatal("read assigned service", err)
	}
	return service, runtime
}

func startAssignedPublisher(t *testing.T, f *privateSeparatedFixture, r deployment.IntegrationRuntime, p *handoffProtection, withdraw <-chan time.Time) runtimeProcess {
	t.Helper()
	r.Protection, r.Withdraw = p, withdraw
	return runAssignedPublisher(t, f, r, context.Background(), nil)
}

func serveAssignedPublisher(t *testing.T, f *privateSeparatedFixture, r deployment.IntegrationRuntime, parent context.Context) func() error {
	t.Helper()
	process := runAssignedPublisher(t, f, r, parent, nil)
	return func() error {
		process.cancel()
		return process.wait()
	}
}

func runAssignedPublisher(t *testing.T, f *privateSeparatedFixture, r deployment.IntegrationRuntime, parent context.Context, expectedStop func(error) bool) runtimeProcess {
	t.Helper()
	// the topology joins visitors before publishers, then stops the relays.
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	ready := make(chan struct{})
	onReady := sync.OnceFunc(func() { close(ready) })
	failed, done := make(chan error, 1), make(chan error, 1)
	r.Observe = func(s deployment.IntegrationStatus) {
		if s.Current && s.Ready > 0 && s.Ready == s.Services {
			onReady()
		}
	}
	r.PublicationFailed = func(_ string, err error) {
		select {
		case failed <- err:
		default:
		}
	}
	go func() { done <- r.Serve(ctx) }()
	join := sync.OnceValue(func() error {
		select {
		case err := <-done:
			if expectedStop != nil && expectedStop(err) {
				return nil
			}
			return err
		case <-time.After(15 * time.Second):
			return errors.New("assigned publisher did not join")
		}
	})
	process := runtimeProcess{name: "assigned publisher", cancel: cancel, wait: join}
	f.owner.publishers = append(f.owner.publishers, process)
	select {
	case <-ready:
	case err := <-failed:
		t.Fatal("assignment failed", err)
	case err := <-done:
		done <- err
		t.Fatal("publisher exited", err)
	case <-time.After(20 * time.Second):
		t.Fatal("assigned publisher never became ready")
	}
	return process
}

func TestIntegrationConnectorHandoffRetainsPostgresTransaction(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	f := newServiceRuntimeFixture(t, false, nil)
	db, err := pgx.ParseConfig(f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort(db.Host, strconv.Itoa(int(db.Port)))
	service, publisher := assignedPostgres(t, f, target)
	var first, second, third, fourth handoffProtection
	withdraw := make(chan time.Time, 1)
	startAssignedPublisher(t, f, publisher, &first, withdraw)
	person, err := f.identity.authority.IdentityContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	client, err := connectorstream.NewControl(f.identity.routes, f.identity.state, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	control := &rebindingControl{Control: client, t: t}
	withdrawn := make(chan time.Time, 1)
	quic, tcp := f.connectors()
	listener, stop := startRuntimeConnector(t, f, service, connectorstream.Config{
		Control: control, IdentityID: person.Identity.Id, RelayQUIC: quic, RelayWebSocket: tcp,
		ObserveWithdrawal: func(until time.Time) { withdrawn <- until },
	})
	defer stop()
	address := listener.Addr().(*net.TCPAddr)
	db.Host, db.Port = address.IP.String(), uint16(address.Port)
	db.TLSConfig, db.Fallbacks = f.visitorRoots.Clone(), nil
	db.TLSConfig.ServerName = service.Endpoint.Hostname
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	open := func() *pgx.Conn {
		t.Helper()
		c, err := pgx.ConnectConfig(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := open()
	defer a.Close(ctx)
	transaction := newPostgresContinuityProbe(t, ctx, a)
	transaction.check(t, ctx)
	original := readRebindingObservation(t, f, service.Id)
	var originalDisplay string
	if err := f.inspect.QueryRowContext(ctx, `SELECT p.display_id FROM control.service_runs r
		JOIN control.integration_publishers p USING(publisher_identity_id) WHERE r.id=$1`, original.runID).Scan(&originalDisplay); err != nil {
		t.Fatal(err)
	}
	withdrawSecond := make(chan time.Time, 1)
	secondProcess := startAssignedPublisher(t, f, publisher, &second, withdrawSecond)
	deadline := time.Now().Add(time.Hour)
	withdraw <- deadline
	select {
	case until := <-withdrawn:
		if !until.After(time.Now()) || until.After(deadline.Add(time.Second)) {
			t.Fatal("connector lost the drain deadline", until)
		}
	case <-ctx.Done():
		t.Fatal("connector did not learn of withdrawal")
	}
	checkStatus := func(want string) {
		t.Helper()
		status, err := f.identity.routes.GetProjectConfiguration(ctx, f.identity.teamID, "handoff", "production")
		if err != nil || status.Publishers == nil || len(*status.Publishers) != 2 {
			t.Fatal("missing publisher observations", err)
		}
		var original, replacement bool
		for _, observation := range *status.Publishers {
			if observation.Service != "db" || observation.Publisher == nil {
				t.Fatal("wrong service or missing publisher", observation)
			}
			if *observation.Publisher == originalDisplay {
				original = observation.State == want && (want == "draining") == (observation.DrainUntil != nil)
			} else {
				replacement = observation.State == "ready" && observation.DrainUntil == nil
			}
		}
		if !original || !replacement {
			t.Fatalf("want %s and ready, got %+v", want, *status.Publishers)
		}
	}
	checkStatus("draining")
	// sockets arriving together during preparation share one replacement.
	const arrivals = 4
	type connection struct {
		c   *pgx.Conn
		err error
	}
	results := make(chan connection, arrivals)
	for range arrivals {
		go func() {
			c, err := pgx.ConnectConfig(ctx, db.Copy())
			results <- connection{c, err}
		}()
	}
	var fresh []*pgx.Conn
	for range arrivals {
		result := <-results
		if result.err != nil {
			t.Error(result.err)
			continue
		}
		fresh = append(fresh, result.c)
		defer result.c.Close(ctx)
	}
	if len(fresh) != arrivals || first.visitors.Load() != 1 || second.visitors.Load() != arrivals || control.selections.Load() != 2 {
		t.Fatal("concurrent arrivals did not share the replacement", len(fresh), first.visitors.Load(), second.visitors.Load(), control.selections.Load())
	}
	b := fresh[0]
	for _, c := range fresh[1:] {
		if err := c.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
	privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
		return second.visitors.Load() == 1, nil
	})
	replacement := newPostgresContinuityProbe(t, ctx, b)
	replacement.check(t, ctx)
	if transaction.pid == replacement.pid || control.selections.Load() != 2 || first.visitors.Load() != 1 || second.visitors.Load() != 1 {
		t.Fatalf("expected one visitor on each publisher: selections=%d visitors=%d/%d", control.selections.Load(), first.visitors.Load(), second.visitors.Load())
	}
	transaction.check(t, ctx)
	transaction.commit(t, ctx)
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	privateWait(t, 10*time.Second, func(call context.Context) (bool, error) {
		var closed bool
		err := f.inspect.QueryRowContext(call, `SELECT closed_at IS NOT NULL FROM control.service_runs WHERE id=$1`, original.runID).Scan(&closed)
		return closed && first.visitors.Load() == 0, err
	})
	checkStatus("stopped")
	replacement.check(t, ctx)
	replacement.commit(t, ctx)
	if second.visitors.Load() != 1 {
		t.Fatal("closing the first visitor released protection on the replacement")
	}
	// a later rollout finds this listener idle. the publisher must still
	// let the connector observe withdrawal before closing its transport.
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
		return second.visitors.Load() == 0, nil
	})
	// let the last publisher stop. selection itself can wake on-demand
	// compute, so only a new socket may ask for the next publisher.
	withdrawSecond <- deadline
	select {
	case <-withdrawn:
	case <-ctx.Done():
		t.Fatal("idle connector missed the second withdrawal")
	}
	if err := secondProcess.wait(); err != nil {
		t.Fatal("idle publisher did not retire", err)
	}
	if got := control.selections.Load(); got != 2 {
		t.Fatal("idle listener requested a publisher without a new visitor", got)
	}
	withdrawThird := make(chan time.Time, 1)
	var cutoff time.Time
	source := publisher
	source.Protection, source.Withdraw = &third, withdrawThird
	// only this publisher may run out of time during shutdown. the connector
	// can also disconnect it first, allowing it to finish normally.
	sourceProcess := runAssignedPublisher(t, f, source, context.Background(), func(err error) bool {
		return !cutoff.IsZero() && !time.Now().Before(cutoff) && errors.Is(err, context.DeadlineExceeded) &&
			failure.OnlyAny(err, context.DeadlineExceeded, context.Canceled)
	})
	var publishers, orders int
	if err := f.inspect.QueryRowContext(ctx, `SELECT count(DISTINCT r.publisher_identity_id),count(DISTINCT o.id)
		FROM control.service_runs r LEFT JOIN control.acme_orders o ON o.service_run_id=r.id WHERE r.service_id=$1`, service.Id).Scan(&publishers, &orders); err != nil || publishers != 3 || orders != 1 {
		t.Fatal("expected three distinct publishers to share one certificate", publishers, orders, err)
	}
	c := open()
	defer c.Close(ctx)
	if err := c.Ping(ctx); err != nil || control.selections.Load() != 3 || third.visitors.Load() != 1 {
		t.Fatal("idle listener did not hand off to the third publisher", err, control.selections.Load(), third.visitors.Load())
	}
	// the old backend must lose its uncommitted transaction at cutoff,
	// without closing a replacement already in use on the same listener.
	held := newPostgresContinuityProbe(t, ctx, c)
	held.check(t, ctx)
	startAssignedPublisher(t, f, publisher, &fourth, nil)
	cutoff = time.Now().Add(12 * time.Second)
	withdrawThird <- cutoff
	select {
	case until := <-withdrawn:
		if until.Sub(cutoff).Abs() > time.Second {
			t.Fatal("unexpected cutoff", until, cutoff)
		}
	case <-ctx.Done():
		t.Fatal("connector missed forced withdrawal")
	}
	d := open()
	defer d.Close(ctx)
	last := newPostgresContinuityProbe(t, ctx, d)
	last.check(t, ctx)
	held.check(t, ctx)
	if _, err := c.WaitForNotification(ctx); err == nil || ctx.Err() != nil || time.Now().Before(cutoff.Add(-time.Second)) {
		t.Fatal("expected source disconnect at cutoff", time.Until(cutoff), err)
	}
	// pgx opens a separate socket for cancellation after the disconnect.
	// its refusal must leave the replacement transaction and listener usable.
	select {
	case <-c.PgConn().CleanupDone():
	case <-ctx.Done():
		t.Fatal("pgx did not finish cancellation")
	}
	if err := sourceProcess.wait(); err != nil {
		t.Fatal("source cleanup at cutoff", err)
	}
	privateWait(t, 5*time.Second, func(call context.Context) (bool, error) {
		var aborted bool
		err := f.inspect.QueryRowContext(call, `SELECT pg_xact_status($1::text::xid8)='aborted'
			AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$2)`, strconv.FormatInt(held.txid, 10), held.pid).Scan(&aborted)
		return aborted && third.visitors.Load() == 0 && fourth.visitors.Load() == 1, err
	})
	last.check(t, ctx)
	last.commit(t, ctx)
	e := open()
	defer e.Close(ctx)
	if err := e.Ping(ctx); err != nil || control.selections.Load() != 4 || fourth.visitors.Load() != 2 {
		t.Fatal("cutoff stopped the replacement listener", err, control.selections.Load(), fourth.visitors.Load())
	}
}
