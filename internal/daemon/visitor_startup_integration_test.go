package daemon

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type startupRuntimeCall struct {
	kind       string
	start, end time.Time
	err        error
}

type startupRuntimeControl struct {
	publisherservice.RunControl
	mu    sync.Mutex
	calls []startupRuntimeCall
}

func (c *startupRuntimeControl) record(kind string, start time.Time, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, startupRuntimeCall{kind: kind, start: start, end: time.Now(), err: err})
}

func (c *startupRuntimeControl) HeartbeatServiceRun(ctx context.Context, service, run string, token credentials.ServiceRunToken, report controlv1.ServiceRunHeartbeat) (controlv1.ServiceRunState, error) {
	start := time.Now()
	result, err := c.RunControl.HeartbeatServiceRun(ctx, service, run, token, report)
	c.record("renewal", start, err)
	return result, err
}

func (c *startupRuntimeControl) WaitPublisherRun(ctx context.Context, scope controlv1.PublisherWatchRun) (controlv1.PublisherWatchChange, error) {
	start := time.Now()
	result, err := c.RunControl.WaitPublisherRun(ctx, scope)
	c.record("watch", start, err)
	return result, err
}

func (c *startupRuntimeControl) overlap(after time.Time) (watches, renewals, failed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, call := range c.calls {
		if !call.end.After(after) {
			continue
		}
		if call.err != nil {
			failed++
			continue
		}
		if call.kind == "watch" && call.end.After(after) {
			watches++
		}
		if call.kind == "renewal" && call.start.After(after) {
			renewals++
		}
	}
	return
}

func (c *startupRuntimeControl) failures(after time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var result error
	for _, call := range c.calls {
		if call.end.After(after) && call.err != nil {
			result = errors.Join(result, fmt.Errorf("%s after %s: %w", call.kind, call.end.Sub(call.start), call.err))
		}
	}
	return result
}

// use real publisher lifetimes and fresh visitor sockets. a test-only insert
// trigger pauses the new run after HTTP publisher authentication, so that
// authentication's own publisher-row lock cannot intercept the fixture gate.
// the gate remains held across a real watch response
// and control-directed renewal on both the shared and independent service.
func TestIntegrationVisitorTrafficDuringSiblingPreparation(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	for _, controls := range []int{1, 2} {
		for _, protocol := range []controlv1.ServiceProtocol{controlv1.ServiceProtocolHTTP, controlv1.ServiceProtocol("tcp")} {
			t.Run(fmt.Sprintf("controls=%d/%s", controls, protocol), func(t *testing.T) {
				t.Parallel()
				ingressMetrics := observability.New("ingress")
				f := newServiceRuntimeFixtureContext(t, false, nil, true, func(role string) context.Context {
					if role == "ingress" {
						return observability.WithMetrics(context.Background(), ingressMetrics)
					}
					return observability.WithMetrics(context.Background(), observability.New(role))
				})
				original := f.publisherControlClient(t)
				routes, authority := original, f.identity.authority
				if controls == 2 {
					routes, authority = startVisitorStartupControl(t, f)
				}
				ingress := startSeparatedPrivateIngressWithServicePorts(t, f, 0, nil)
				metricsServer := httptest.NewServer(ingressMetrics.Handler())
				cleanupIntegrationHTTPServer(t, metricsServer, f.owner)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
				defer cancel()
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, r.URL.Path)
				}))
				cleanupIntegrationHTTPServer(t, target, f.owner)
				httpProtocol, anonymous := controlv1.ServiceProtocolHTTP, controlv1.Anonymous
				independent, err := f.identity.routes.CreateService(ctx, f.identity.teamID, "independent", "independent",
					controlv1.ServiceMetadata{Protocol: httpProtocol},
					&controlv1.ProjectServiceConfiguration{Protocol: &httpProtocol, Public: new(true), Target: target.URL,
						Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &anonymous}}})
				if err != nil {
					t.Fatal(err)
				}
				targetAddress := strings.TrimPrefix(target.URL, "http://")
				sharedTarget := target.URL
				if protocol != httpProtocol {
					sharedTarget = startPrivateEchoTarget(t, f.owner).address
				}
				shared, err := f.identity.routes.CreateService(ctx, f.identity.teamID, "shared", "shared",
					controlv1.ServiceMetadata{Protocol: protocol, PublisherPool: true},
					&controlv1.ProjectServiceConfiguration{Protocol: &protocol, Public: new(true), Target: sharedTarget,
						Http: func() *controlv1.ProjectServiceHTTP {
							if protocol == httpProtocol {
								return &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &anonymous}}
							}
							return nil
						}()})
				if err != nil {
					t.Fatal(err)
				}
				quic, tcp := f.connectors()
				enroll := func(client *clientcontrol.Client, auth *clientauthority.Client, service controlv1.Service, target string) (publisherservice.RunConfig, *startupRuntimeControl) {
					t.Helper()
					enrollment, err := client.CreatePublisherEnrollment(ctx, controlv1.CreatePublisherEnrollmentRequest{
						TeamId: service.TeamId, ServiceId: &service.Id, Kind: controlv1.CreatePublisherEnrollmentRequestKindInstalled, Name: "visitor-startup"})
					if err != nil {
						t.Fatal(err)
					}
					native, identity, err := publisheridentity.EnrollNative(ctx, f.identity.state, publisheridentity.NativeControl{Services: client}, auth, enrollment.EnrollmentKey)
					if err != nil {
						t.Fatal(err)
					}
					access, err := native.Access(ctx)
					if err != nil {
						t.Fatal(err)
					}
					observed := &startupRuntimeControl{RunControl: native}
					return publisherservice.RunConfig{
						Control: observed, Access: func(context.Context) (string, error) { return access, nil },
						State: f.identity.state, ServiceID: service.Id, Target: target,
						PublisherIdentityID: identity.ClientId, PublisherGrantID: identity.GrantId, PublisherKeyID: identity.KeyId,
						Metadata: publisheridentity.ServiceMetadata(service), RelayQUIC: quic, RelayWebSocket: tcp,
						DrainTime: time.Second,
					}, observed
				}
				sharedConfig, sharedCalls := enroll(original, f.identity.authority, shared, strings.TrimPrefix(sharedTarget, "http://"))
				independentConfig, independentCalls := enroll(routes, authority, independent, targetAddress)
				siblingConfig, _ := enroll(routes, authority, shared, strings.TrimPrefix(sharedTarget, "http://"))
				var sharedHealthy, siblingHealthy atomic.Bool
				sharedHealthy.Store(true)
				siblingHealthy.Store(true)
				sharedConfig.Healthy = func(context.Context) bool { return sharedHealthy.Load() }
				siblingConfig.Healthy = func(context.Context) bool { return siblingHealthy.Load() }
				live := startOwnedIntegrationPublisher(t, f.owner, sharedConfig, nil)
				first := waitForPublisherReady(t, live)
				other := startOwnedIntegrationPublisher(t, f.owner, independentConfig, nil)
				otherRun := waitForPublisherReady(t, other)
				waitForReadyPublisherConnections(t, f.inspect, first.ServiceId, first.RunNumber, 2)
				waitForIngressRoutingCurrent(t, f.inspect, 1)
				waitForAppliedServiceRouting(t, f.inspect, first.ServiceRunId, strings.TrimPrefix(metricsServer.URL, "http://"))
				waitForAppliedServiceRouting(t, f.inspect, otherRun.ServiceRunId, strings.TrimPrefix(metricsServer.URL, "http://"))
				var material tls.Certificate
				if protocol != httpProtocol {
					person, err := f.identity.authority.IdentityContext(ctx)
					if err != nil {
						t.Fatal(err)
					}
					device, err := f.identity.state.EnsureEnrolledVisitorDevice(ctx, person.Identity.Id, f.identity.routes.EnrollVisitorDevice)
					if err != nil {
						t.Fatal(err)
					}
					material = issueServiceClientCertificate(t, f, shared.Id, device.ID)
				}
				// use the shared real-socket edge adapter to supply public 443
				// and native destination metadata without binding privileged 443.
				transport := &http.Transport{TLSClientConfig: f.visitorRoots.Clone(), DisableKeepAlives: true,
					DialContext: workloadPublicEndpointDialer(t, ingress.ingresses[0].server, 443)}
				defer transport.CloseIdleConnections()
				client := &http.Client{Transport: transport}
				httpVisit := func(ctx context.Context, service controlv1.Service) error {
					r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+service.Endpoint.Hostname+"/startup-proof", nil)
					if err != nil {
						return err
					}
					response, err := client.Do(r)
					if err != nil {
						return err
					}
					body, readErr := io.ReadAll(response.Body)
					closeErr := response.Body.Close()
					if response.StatusCode != http.StatusOK || string(body) != "/startup-proof" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
						return errors.Join(fmt.Errorf("visitor did not receive verified application bytes: status=%d", response.StatusCode), readErr, closeErr)
					}
					return errors.Join(readErr, closeErr)
				}
				nativeDial := workloadPublicEndpointDialer(t, ingress.ingresses[0].server, shared.Endpoint.Port)
				sharedVisit := func(ctx context.Context) error {
					if protocol == httpProtocol {
						return httpVisit(ctx, shared)
					}
					raw, err := nativeDial(ctx, "tcp", net.JoinHostPort(shared.Endpoint.Hostname, strconv.Itoa(shared.Endpoint.Port)))
					if err != nil {
						return err
					}
					defer raw.Close()
					connection := tls.Client(raw, &tls.Config{RootCAs: f.visitorRoots.RootCAs, ServerName: shared.Endpoint.Hostname,
						MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{material}})
					if deadline, ok := ctx.Deadline(); ok {
						_ = connection.SetDeadline(deadline)
					}
					if err := connection.HandshakeContext(ctx); err != nil {
						return err
					}
					if _, err := io.WriteString(connection, "startup-proof\n"); err != nil {
						return err
					}
					body := make([]byte, len("startup-proof\n"))
					if _, err := io.ReadFull(connection, body); err != nil {
						return err
					}
					if string(body) != "startup-proof\n" {
						return errors.New("public TCP visitor lost application bytes")
					}
					return nil
				}
				actor := startStartupTraffic(t, ctx, sharedVisit, func(ctx context.Context) error { return httpVisit(ctx, independent) })
				defer actor.join(t)
				actor.awaitRound(t, ctx)
				if _, err := f.inspect.ExecContext(ctx, `CREATE FUNCTION control.test_hold_sibling_preparation() RETURNS trigger LANGUAGE plpgsql AS $$
					BEGIN
						PERFORM pg_advisory_xact_lock(hashtextextended('tnl:test:sibling-preparation:' || NEW.publisher_identity_id,0));
						RETURN NEW;
					END;
					$$;
					CREATE TRIGGER test_hold_sibling_preparation BEFORE INSERT ON control.service_runs
					FOR EACH ROW EXECUTE FUNCTION control.test_hold_sibling_preparation()`); err != nil {
					t.Fatal(err)
				}
				gate, err := f.inspect.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := gate.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
						t.Error("publisher gate rollback", err)
					}
				}()
				var blocker int
				if err := gate.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
					t.Fatal(err)
				}
				if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('tnl:test:sibling-preparation:' || $1::text,0))`, siblingConfig.PublisherIdentityID); err != nil {
					t.Fatal(err)
				}
				sibling := startOwnedIntegrationPublisher(t, f.owner, siblingConfig, nil)
				privateWait(t, 5*time.Second, func(ctx context.Context) (bool, error) {
					var waiting bool
					err := f.inspect.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
						WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
						AND query LIKE '-- name: PrepareServiceRun%' AND wait_event_type='Lock' AND wait_event='advisory')`, blocker).Scan(&waiting)
					return waiting, err
				})
				heldAt := time.Now()
				for _, observation := range []struct {
					client *clientcontrol.Client
					calls  *startupRuntimeControl
					run    controlv1.ServiceRunPreparation
				}{{original, sharedCalls, first}, {routes, independentCalls, otherRun}} {
					start := time.Now()
					changes, err := observation.client.WatchPublisherRuns(ctx, []controlv1.PublisherWatchRun{{
						ServiceId: observation.run.ServiceId, ServiceRunId: observation.run.ServiceRunId,
						RunNumber: observation.run.RunNumber, RunToken: observation.run.RunToken,
					}})
					if err == nil && (len(changes) != 1 || changes[0].ServiceRunId != observation.run.ServiceRunId) {
						err = errors.New("watch response lost its exact live run")
					}
					observation.calls.record("watch", start, err)
					if err != nil {
						t.Fatal("real watch response failed while sibling preparation remained held", err)
					}
				}
				privateWait(t, 45*time.Second, func(context.Context) (bool, error) {
					sharedWatches, sharedRenewals, sharedFailures := sharedCalls.overlap(heldAt)
					otherWatches, otherRenewals, otherFailures := independentCalls.overlap(heldAt)
					if sharedFailures+otherFailures != 0 {
						return false, errors.Join(sharedCalls.failures(heldAt), independentCalls.failures(heldAt))
					}
					return sharedWatches > 0 && sharedRenewals > 0 && otherWatches > 0 && otherRenewals > 0, nil
				})
				heldFor := time.Since(heldAt)
				sharedWatches, sharedRenewals, _ := sharedCalls.overlap(heldAt)
				otherWatches, otherRenewals, _ := independentCalls.overlap(heldAt)
				heldVisitors, slowest := actor.completedSince(heldAt)
				if heldVisitors < 2 {
					t.Fatal("held preparation did not overlap fresh requests to both services")
				}
				t.Logf("held_startup controls=%d protocol=%s held=%s visitor_completions=%d slowest=%s watches=%d/%d renewals=%d/%d",
					controls, protocol, heldFor, heldVisitors, slowest, sharedWatches, otherWatches, sharedRenewals, otherRenewals)
				if err := gate.Commit(); err != nil {
					t.Fatal(err)
				}
				siblingRun := waitForPublisherReady(t, sibling)
				actor.awaitRound(t, ctx)
				// quiesce only shared requests before deliberate health withdrawal.
				// independent requests continue. the fixture makes no lossless
				// shutdown or health-change claim; withheld offers are counted.
				actor.pauseShared()
				withdraw := func(health *atomic.Bool, run controlv1.ServiceRunPreparation) {
					t.Helper()
					health.Store(false)
					privateWait(t, 45*time.Second, func(ctx context.Context) (bool, error) {
						var healthy bool
						err := f.inspect.QueryRowContext(ctx, `SELECT healthy FROM control.service_runs WHERE id=$1`, run.ServiceRunId).Scan(&healthy)
						return !healthy, err
					})
					waitForIngressServiceRoutingAfter(t, time.Now(), []string{strings.TrimPrefix(metricsServer.URL, "http://")}, 10*time.Second)
				}
				withdraw(&sharedHealthy, first)
				stopIntegrationPublisher(t, live)
				sharedHealthy.Store(true)
				replacement := startOwnedIntegrationPublisher(t, f.owner, sharedConfig, nil)
				replacementRun := waitForPublisherReady(t, replacement)
				if replacementRun.RunNumber <= first.RunNumber || replacementRun.ServiceRunId == first.ServiceRunId {
					t.Fatal("replacement did not advance the exact shared run")
				}
				waitForAppliedServiceRouting(t, f.inspect, replacementRun.ServiceRunId, strings.TrimPrefix(metricsServer.URL, "http://"))
				actor.resumeShared()
				actor.awaitRound(t, ctx)
				actor.pauseShared()
				withdraw(&siblingHealthy, siblingRun)
				stopIntegrationPublisher(t, sibling)
				if err := f.identity.routes.RevokePublisherIdentity(ctx, shared.TeamId, siblingConfig.PublisherIdentityID); err != nil {
					t.Fatal(err)
				}
				changes, err := routes.WatchPublisherRuns(ctx, []controlv1.PublisherWatchRun{{ServiceId: shared.Id,
					ServiceRunId: siblingRun.ServiceRunId, RunNumber: siblingRun.RunNumber, RunToken: siblingRun.RunToken}})
				if err != nil || len(changes) != 1 || changes[0].ServiceRunId != siblingRun.ServiceRunId ||
					changes[0].ConnectorRevision != -1 || changes[0].PolicyBookmark != "" {
					t.Fatal("retired publisher watch did not return its negative-only hint", err)
				}
				_, err = routes.HeartbeatServiceRun(ctx, shared.Id, siblingRun.ServiceRunId, credentials.ServiceRunToken(siblingRun.RunToken),
					controlv1.ServiceRunHeartbeat{Healthy: true, StreamCapacity: 4})
				var denied *clientcontrol.ProblemError
				parts, joined := err.(interface{ Unwrap() []error })
				denialOnly := joined && errors.Is(err, clientcontrol.ErrNotFound) && errors.As(err, &denied) &&
					denied.Status == http.StatusNotFound && denied.Problem.Code == controlv1.NotFound
				if denialOnly {
					denialOnly = len(parts.Unwrap()) == 2
					for _, cause := range parts.Unwrap() {
						denialOnly = denialOnly && (failure.Only(cause, clientcontrol.ErrNotFound) || failure.Only(cause, denied))
					}
				}
				if !denialOnly {
					t.Fatal("retired publisher retained renewal authority or lost the denial", err)
				}
				actor.resumeShared()
				actor.awaitRound(t, ctx)
				actor.join(t)
				stopIntegrationPublisher(t, replacement)
				stopIntegrationPublisher(t, other)
				var open, reserved int
				if err := f.inspect.QueryRowContext(ctx, `SELECT
					(SELECT count(*) FROM control.service_runs WHERE service_id=ANY($1::text[]) AND closed_at IS NULL),
					(SELECT count(*) FROM control.service_connection_slots WHERE service_id=ANY($1::text[]) AND session_open)`,
					[]string{shared.Id, independent.Id}).Scan(&open, &reserved); err != nil || open != 0 || reserved != 0 {
					t.Error("runtime cleanup retained runs or assignments", open, reserved, err)
				}
				t.Logf("controls=%d protocol=%s gate_held=%s shared/independent watches and renewals overlapped; health-gated replacement advanced; revoked renewal denied and watch negative-only; open_runs=%d reserved_assignments=%d",
					controls, protocol, heldFor, open, reserved)
			})
		}
	}
}

type startupTraffic struct {
	stop, done chan struct{}
	round      chan struct{}
	once       sync.Once
	mu         sync.Mutex
	outcomes   []startupRuntimeCall
	shared     sync.Mutex
	paused     atomic.Bool
	withheld   int
}

func (a *startupTraffic) pauseShared() {
	a.shared.Lock()
	a.paused.Store(true)
	a.shared.Unlock()
}

func (a *startupTraffic) resumeShared() { a.paused.Store(false) }

func (a *startupTraffic) completedSince(at time.Time) (count int, slowest time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, outcome := range a.outcomes {
		if outcome.start.After(at) && outcome.err == nil {
			count++
			slowest = max(slowest, outcome.end.Sub(outcome.start))
		}
	}
	return
}

func startStartupTraffic(t *testing.T, ctx context.Context, shared, independent func(context.Context) error) *startupTraffic {
	t.Helper()
	actor := &startupTraffic{stop: make(chan struct{}), done: make(chan struct{}), round: make(chan struct{}, 1)}
	go func() {
		defer close(actor.done)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-actor.stop:
				return
			case <-ctx.Done():
				return
			default:
			}
			for index, visit := range []func(context.Context) error{shared, independent} {
				if index == 0 {
					actor.shared.Lock()
					if actor.paused.Load() {
						actor.mu.Lock()
						actor.withheld++
						actor.mu.Unlock()
						actor.shared.Unlock()
						continue
					}
				}
				start := time.Now()
				call, stop := context.WithTimeout(ctx, 3*time.Second)
				err := visit(call)
				stop()
				actor.mu.Lock()
				actor.outcomes = append(actor.outcomes, startupRuntimeCall{kind: []string{"shared", "independent"}[index], start: start, end: time.Now(), err: err})
				actor.mu.Unlock()
				if index == 0 {
					actor.shared.Unlock()
				}
			}
			select {
			case actor.round <- struct{}{}:
			default:
			}
			select {
			case <-actor.stop:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	t.Cleanup(func() { actor.join(t) })
	return actor
}

func (a *startupTraffic) awaitRound(t *testing.T, ctx context.Context) {
	t.Helper()
	counts := func() [2]int {
		a.mu.Lock()
		defer a.mu.Unlock()
		var result [2]int
		for _, outcome := range a.outcomes {
			if outcome.err == nil {
				index := 0
				if outcome.kind == "independent" {
					index = 1
				}
				result[index]++
			}
		}
		return result
	}
	before := counts()
	for {
		after := counts()
		if after[0] > before[0] && after[1] > before[1] {
			return
		}
		select {
		case <-a.round:
		case <-a.done:
			t.Fatal("visitor actor stopped before the next lifecycle phase")
		case <-ctx.Done():
			t.Fatal("visitor actor did not finish its bounded requests", ctx.Err())
		}
	}
}

func (a *startupTraffic) join(t *testing.T) {
	t.Helper()
	a.once.Do(func() {
		close(a.stop)
		select {
		case <-a.done:
		case <-time.After(7 * time.Second):
			t.Error("visitor actor did not join")
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		failed, canceled := 0, 0
		for _, outcome := range a.outcomes {
			if outcome.err != nil {
				if failure.Only(outcome.err, context.Canceled) {
					canceled++
				} else {
					failed++
				}
				t.Errorf("%s visitor request started at %s failed after %s: %v", outcome.kind, outcome.start.UTC().Format(time.RFC3339Nano), outcome.end.Sub(outcome.start), outcome.err)
			}
		}
		t.Logf("visitor requests offered=%d completed=%d failed=%d canceled=%d intentionally_withheld_shared_during_retirement=%d; requests are not retried",
			len(a.outcomes), len(a.outcomes)-failed-canceled, failed, canceled, a.withheld)
	})
}

func startVisitorStartupControl(t *testing.T, f *privateSeparatedFixture) (*clientcontrol.Client, *clientauthority.Client) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	database, err := controlstate.Open(ctx, f.databaseURL, serviceRuntimeStorageKey, "", f.controlConfig.ManagedURLMode)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	config := f.controlConfig
	control, private, public := serviceRuntimeListener(t, f.owner), serviceRuntimeListener(t, f.owner), serviceRuntimeListener(t, f.owner)
	config.ControlListen, config.PrivateControlListen = control.Addr().String(), private.Addr().String()
	serveIntegrationControlProxy(t, f.owner, public, config.ControlListen, serviceRuntimeTLS(t, f.certificateAuthority, config.ServerHostname()))
	secrets, err := serverhttp.NewBearerSecrets(serviceRuntimeClusterSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	process := &daemon{database: database, cancel: cancel, componentDone: make(chan error, 1), startedAt: time.Now(),
		clusterSecret: serviceRuntimeClusterSecret, clusterSecrets: secrets, serviceHTTP: f.serviceHTTP,
		controlTLS: serviceRuntimeTLS(t, f.certificateAuthority, config.ServerHostname()), relayClientTLS: f.roots}
	f.owner.ownDaemon(daemonconfig.RoleControl, process)
	metrics := observability.New("control")
	database.Instrument(metrics)
	handler, err := newPublicAPIHandler(ctx, config, time.Now(), f.serviceHTTP, database, metrics, process, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := controlSettingsFrom(config)
	settings.listener = control
	if err := process.startControl(settings, handler); err != nil {
		t.Fatal(err)
	}
	privateSettings := privateControlSettingsFrom(config)
	privateSettings.listener = private
	if err := process.startPrivateControlAPIs(ctx, privateSettings, metrics); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: f.roots.Clone(), DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, public.Addr().String())
	}}
	f.owner.cleanupResource(t, transport.CloseIdleConnections)
	stored, found, err := f.identity.state.ControlSession(t.Context())
	if err != nil || !found {
		t.Fatal("second control lacks the existing authenticated session", err)
	}
	httpClient := &http.Client{Transport: transport}
	routes, err := clientcontrol.New(config.ControlOrigin(), httpClient, credentials.AccessToken(stored.AccessToken))
	if err != nil {
		t.Fatal(err)
	}
	authority, err := clientauthority.New(config.ControlOrigin(), httpClient, credentials.AccessToken(stored.AccessToken))
	if err != nil {
		t.Fatal(err)
	}
	return routes, authority
}
