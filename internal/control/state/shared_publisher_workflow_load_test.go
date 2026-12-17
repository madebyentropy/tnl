package state

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/certificatetest"
)

func TestIntegrationSharedPublisherCompleteWorkflow(t *testing.T) {
	for _, controls := range []int{1, 2} {
		t.Run(fmt.Sprintf("controls=%d", controls), func(t *testing.T) {
			runSharedPublisherWorkflow(t, 8, 8, controls, 8, 0, controls == 2, mixedWorkflowOptions{})
		})
	}
}

func TestIntegrationSharedPublisherReportingWorkflow(t *testing.T) {
	runSharedPublisherReportingWorkflow(t, 1, false)
}

func TestIntegrationSharedPublisherReportingWorkflowOrdinary(t *testing.T) {
	runSharedPublisherReportingWorkflow(t, 1, true)
}

func TestIntegrationSharedPublisherReportingWorkflowTwoControls(t *testing.T) {
	runSharedPublisherReportingWorkflow(t, 2, false)
}

func TestIntegrationSharedPublisherReportingWorkflowTwoControlsOrdinary(t *testing.T) {
	runSharedPublisherReportingWorkflow(t, 2, true)
}

func runSharedPublisherReportingWorkflow(t *testing.T, controls int, ordinary bool) {
	t.Helper()
	runSharedPublisherWorkflow(t, 4, 4, controls, 8, 0, true, mixedWorkflowOptions{
		enrollEach: true, reportEvents: 16, history: 2, ordinary: ordinary, pooled: *workflowPooler,
	})
}

func TestLoadSharedPublisherCompleteWorkflow(t *testing.T) {
	runLoadSharedPublisherWorkflow(t, mixedWorkflowOptions{})
}

func TestLoadSharedPublisherReportingWorkflow(t *testing.T) {
	runLoadSharedPublisherWorkflow(t, mixedWorkflowOptions{
		enrollEach: true, reportEvents: *loadAuditEvents, history: *loadRetiredPublishers, ordinary: *loadOrdinary, pooled: *workflowPooler,
	})
}

type mixedWorkflowOptions struct {
	enrollEach   bool
	reportEvents int
	history      int
	ordinary     bool
	pooled       bool
}

func runLoadSharedPublisherWorkflow(t *testing.T, options mixedWorkflowOptions) {
	t.Helper()
	testutil.RequireTestTier(t, testutil.TestTierDatabaseLoad)
	if *loadWorkflows < 2 || *loadWorkflows > 10000 || *loadStarts < 1 || *loadStarts > 10000 ||
		*loadControls < 1 || *loadControls > 2 || (*loadPoolConns != 8 && *loadPoolConns != 16 && *loadPoolConns != 32) ||
		*loadDelay < 0 || *loadDelay > 50*time.Millisecond {
		t.Fatal("mixed workflow requires 2..10000 publishers, 1..10000 concurrent starts, 1..2 controls, 8/16/32 connections and 0..50ms command delay")
	}
	if options.enrollEach && (options.reportEvents < 1 || options.reportEvents > 256 || options.history < 0 || options.history > 100000) {
		t.Fatal("reporting workflow requires 1..256 audit events per report and 0..100000 retired publishers")
	}
	for _, cohorts := range []bool{false, true} {
		t.Run(fmt.Sprintf("cohorts=%t", cohorts), func(t *testing.T) {
			runSharedPublisherWorkflow(t, *loadWorkflows, *loadStarts, *loadControls, *loadPoolConns, *loadDelay, cohorts, options)
		})
	}
}

type mixedObservationTraceKey struct{}

type mixedQueryTraceKey struct{}

type mixedQueryTrace struct {
	statements, exchanges, acquisitions atomic.Int64
	acquireTime, heldTime               atomic.Int64
}

type mixedWorkflowTracer struct {
	*queryDelayTracer
	conflicts, observations atomic.Int64
	mu                      sync.Mutex
	held                    map[*pgx.Conn]mixedHeldConnection
}

type mixedHeldConnection struct {
	started time.Time
	stats   *mixedQueryTrace
}

func (r *mixedWorkflowTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if stats, ok := ctx.Value(mixedQueryTraceKey{}).(*mixedQueryTrace); ok {
		stats.statements.Add(1)
		stats.exchanges.Add(1)
	}
	if observations, ok := ctx.Value(mixedObservationTraceKey{}).(*atomic.Int64); ok && diagnosticQueryName(data.SQL) == "ObserveServiceRun" {
		r.observations.Add(1)
		observations.Add(1)
	}
	return r.queryDelayTracer.TraceQueryStart(ctx, conn, data)
}

func (r *mixedWorkflowTracer) TraceBatchStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	if stats, ok := ctx.Value(mixedQueryTraceKey{}).(*mixedQueryTrace); ok {
		stats.statements.Add(int64(data.Batch.Len()))
		stats.exchanges.Add(1)
	}
	return r.queryDelayTracer.TraceBatchStart(ctx, conn, data)
}

func (r *mixedWorkflowTracer) TraceAcquireEnd(ctx context.Context, pool *pgxpool.Pool, data pgxpool.TraceAcquireEndData) {
	r.connectionTracer.TraceAcquireEnd(ctx, pool, data)
	stats, ok := ctx.Value(mixedQueryTraceKey{}).(*mixedQueryTrace)
	if !ok {
		return
	}
	if started, ok := ctx.Value(acquireStartedKey{}).(time.Time); ok {
		stats.acquireTime.Add(int64(time.Since(started)))
	}
	if data.Err != nil {
		return
	}
	stats.acquisitions.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held == nil {
		r.held = make(map[*pgx.Conn]mixedHeldConnection)
	}
	r.held[data.Conn] = mixedHeldConnection{started: time.Now(), stats: stats}
}

func (r *mixedWorkflowTracer) TraceRelease(_ *pgxpool.Pool, data pgxpool.TraceReleaseData) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if held, ok := r.held[data.Conn]; ok {
		held.stats.heldTime.Add(int64(time.Since(held.started)))
		delete(r.held, data.Conn)
	}
}

func (r *mixedWorkflowTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	var postgres *pgconn.PgError
	if errors.As(data.Err, &postgres) && postgres.Code == "40001" {
		r.conflicts.Add(1)
	}
	r.queryDelayTracer.TraceQueryEnd(ctx, conn, data)
	if data.Err == nil && data.CommandTag.String() == "BEGIN" {
		mixedOverlapTransaction(ctx)
	}
}

// each worker owns a complete sequence, including recovery and retirement.
// paired publishers keep a ready sibling live across revocation.
// only certificate signing is local fixture work; installation uses real state
// authority. this proves database coordination, not public DNS or transport.
func runSharedPublisherWorkflow(t *testing.T, publishers, parallel, controlCount, poolConns int, delay time.Duration, cohorts bool, options mixedWorkflowOptions) {
	t.Helper()
	f := newServicePublicationFixture(t)
	d, now := f.database, time.Now()
	if err := d.CloseServiceRun(t.Context(), f.service.ID, f.run.RunID, f.run.Token, now); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsurePrimaryIngressPool(t.Context(), []string{"192.0.2.10"}, nil, now); err != nil {
		t.Fatal(err)
	}
	request := appliedProjectRequest(t, d, now)
	domain := appliedEndpointDomain(t, d, request.TeamID, request.ActorID, "workflow.example.test", now)
	canonical := "production." + domain.CanonicalDomain
	parent := "publishers." + canonical
	request.DNSAutomation = true
	request.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{DomainID: domain.ID},
		Services: map[string]ProjectServiceConfiguration{"web": {
			Target: "http://localhost:3000", Public: new(true), Hostname: canonical,
			RunAliasParent: parent, CertificateScope: parent,
		}}}
	request = selectedProjectRequest(request, "production")
	applied, err := d.ApplyProjectConfiguration(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied.Services) != 1 || applied.Services[0].ServiceID == "" {
		t.Fatal("fixture did not create exactly one shared service")
	}
	serviceID := applied.Services[0].ServiceID
	scope := DeploymentScope{TeamID: request.TeamID, ProjectKey: request.ProjectKey, ActorID: request.ActorID}
	var sharedEnrollment DeploymentPublisherEnrollment
	if !options.enrollEach {
		sharedEnrollment, err = testDeploymentPublisherEnrollment(d, t.Context(), request.TeamID, request.ProjectKey,
			request.Deployment, request.ActorID, publishers, time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	seedMixedPublisherHistory(t, d, scope, request.Deployment, serviceID, options.history)
	if err := d.PrepareVisitorSigningKeys(t.Context(), testVisitorIssuer, now); err != nil {
		t.Fatal(err)
	}
	issuer := certificatetest.New(t, now)
	certificate := issuer.Issue(t, []string{"*." + parent, canonical}, now.Add(-time.Minute), now.Add(time.Hour), nil)
	servingURL := d.pool.Config().ConnString()
	if options.pooled {
		servingURL = testutil.PooledPostgresDatabaseURL(t, servingURL)
	}
	serving, err := url.Parse(servingURL)
	if err != nil {
		t.Fatal(err)
	}
	params := serving.Query()
	params.Set("pool_max_conns", fmt.Sprint(poolConns))
	serving.RawQuery = params.Encode()
	controls := make([]*Database, controlCount)
	traces := make([]*mixedWorkflowTracer, controlCount)
	for index := range controls {
		control, err := (PoolConfig{
			URL: serving.String(), DisablePreparedStatements: options.ordinary,
			PublicationAdmission: PublicationAdmissionConfig{Active: 6, Outstanding: 512},
		}).
			Open(t.Context(), testStorageKey, "", d.managedURLMode)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(control.Close)
		config := control.pool.Config()
		if config.MaxConns != int32(poolConns) {
			t.Fatal("mixed workflow did not open the selected connection capacity")
		}
		if control.publicationAdmission.concurrency != 6 || control.publicationAdmission.capacity != 512 {
			t.Fatal("mixed workflow requires fixed six-call admission and 512 outstanding calls per control")
		}
		// retain Open's initialized activity, admission, connection hooks and
		// storage state; replace only the idle pool to instrument its queries.
		trace := &mixedWorkflowTracer{queryDelayTracer: &queryDelayTracer{
			connectionTracer: config.ConnConfig.Tracer.(*connectionTracer), delay: delay,
		}}
		config.ConnConfig.Tracer = trace
		pool, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		control.pool.Close()
		control.pool = pool
		controls[index], traces[index] = control, trace
		if options.pooled {
			settings := control.poolerDiagnostics(t.Context())
			if settings.Error != "" || settings.Settings["pool_mode"] != "transaction" ||
				settings.Settings["default_pool_size"] != "45" || settings.Settings["max_db_connections"] != "45" ||
				settings.Settings["reserve_pool_size"] != "0" {
				t.Fatal("transaction pooler did not expose the required shared 45-backend budget", settings)
			}
			t.Logf("control=%d pooler_mode=transaction pooler_default_pool_size=45 pooler_max_db_connections=45 pooler_reserve_pool_size=0", index)
		}
	}
	keys := make([]publisherproof.PrivateKey, publishers)
	for index := range keys {
		_, keys[index], err = publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	results, cleanup := make([]mixedWorkflowResult, publishers), make([]mixedWorkflowResult, publishers)
	readiness := make([]mixedWorkflowResult, publishers)
	activities := make([][]*mixedPublisherActivity, publishers)
	members := make([]DeploymentPublisherIdentity, publishers)
	runs := make([][]ServiceRunState, publishers)
	overlapStages := []string{"initial-prepare"}
	if options.enrollEach {
		overlapStages = append([]string{"enrollment-create"}, overlapStages...)
	}
	if cohorts {
		overlapStages = append(overlapStages, "recovery-prepare")
	}
	overlaps := make([]*mixedStartupOverlap, len(overlapStages))
	overlapWaits := make([]mixedWorkflowResult, len(overlapStages))
	type interleaving struct{ initial, recovery, ready, revoked, finished chan struct{} }
	gates := make([]interleaving, publishers)
	for index := range gates {
		gates[index] = interleaving{make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})}
	}
	names := []string{"enroll", "runtime-start", "assignments", "access"}
	if options.enrollEach {
		names = append([]string{"enrollment-create"}, names...)
	}
	for _, prefix := range []string{"initial", "recovery"} {
		for _, stage := range []string{"prepare", "start", "policy", "alias-policy", "certificate", "claim-0", "ready-0", "claim-1", "ready-1", "heartbeat", "watch"} {
			if prefix == "recovery" && stage == "heartbeat" {
				names = append(names, "authority-overlap")
			}
			names = append(names, prefix+"-"+stage)
		}
		if options.reportEvents > 0 {
			names = append(names, prefix+"-audit-initial")
		}
		names = append(names, prefix+"-live")
		if prefix == "initial" {
			names = append(names, "sibling-initial")
			if cohorts {
				names = append(names, "sibling-recovery")
			}
		}
		if options.reportEvents > 0 {
			names = append(names, prefix+"-audit-replay")
		}
		if prefix == "initial" {
			names = append(names, "close", "closed-policy")
		}
	}
	names = append(names, "runtime-renew", "runtime-stop", "revoke", "revoked-policy")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	watches := make([]*mixedPublisherWatches, controlCount)
	for index, control := range controls {
		watches[index] = startMixedPublisherWatches(ctx, control)
		defer watches[index].join()
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	start := make(chan struct{})
	startSlots := make(chan struct{}, min(parallel, publishers))
	var entered sync.WaitGroup
	entered.Add(publishers)
	var offered time.Time
	var activeStarts, peakStarts atomic.Int64
	for index := range publishers {
		workers.Go(func() {
			entered.Done()
			<-start
			func() {
				defer close(gates[index].finished)
				result := &results[index]
				// skew requests toward one control rather than relying on an
				// unrealistically perfect round-robin load balancer.
				selected := 0
				if controlCount == 2 && index%4 == 3 {
					selected = 1
				}
				control, other := controls[selected], controls[(selected+1)%controlCount]
				defer func() {
					if readiness[index].stages == nil {
						err := result.stopErr
						if err == nil {
							err = errors.New("publisher never reached readiness")
						}
						readiness[index].stages = map[string]mixedStageResult{"offered-to-ready": {
							attempted: true, elapsed: time.Since(offered), err: err,
						}}
					}
					for _, activity := range activities[index] {
						activity.join()
					}
				}()
				member := &members[index]
				enrollment := sharedEnrollment
				defer func() {
					for _, activity := range activities[index] {
						activity.join()
					}
					if member.PublisherIdentityID == "" {
						return
					}
					// cleanup owns an independent deadline and outcome even
					// after a workload deadline or joined cancellation error.
					cleanup[index].stage(context.WithoutCancel(ctx), "revoke", 10*time.Second, func(call context.Context) error {
						return other.RevokeDeploymentPublisher(call, scope, enrollment.DeploymentID, member.PublisherIdentityID, time.Now())
					})
				}()
				var startupOverlap *mixedStartupOverlap
				step := func(name string, operation func(context.Context) error) bool {
					deadline := 10 * time.Second
					if name == "initial-policy" || name == "initial-alias-policy" || name == "recovery-policy" || name == "recovery-alias-policy" ||
						name == "initial-heartbeat" || name == "recovery-heartbeat" {
						deadline = 2 * time.Second
					}
					if name == "initial-watch" || name == "recovery-watch" {
						deadline = 3 * time.Second
					}
					if name == "initial-live" || name == "recovery-live" || name == "authority-overlap" ||
						name == "sibling-initial" || name == "sibling-recovery" {
						deadline = 2 * time.Minute
					}
					return result.stage(ctx, name, deadline, func(call context.Context) error {
						if startupOverlap != nil && startupOverlap.stage == name {
							defer startupOverlap.disarm()
							call = context.WithValue(call, mixedOverlapContextKey{}, mixedOverlapCall{barrier: startupOverlap, kind: "startup"})
						}
						return operation(call)
					})
				}
				waitSibling := func(call context.Context, partner int, ready <-chan struct{}) error {
					if partner >= publishers {
						return nil
					}
					select {
					case <-ready:
						return nil
					case <-gates[partner].finished:
						select {
						case <-ready:
							return nil
						default:
							return errors.New("sibling failed before its overlap barrier")
						}
					case <-call.Done():
						return call.Err()
					}
				}
				// retain a burst of the other offered publishers, but keep one
				// sibling back so even a fast initial burst has live activity
				// during new enrollment and startup. cohorts retain every pair.
				if index == 1 || (cohorts && index%2 != 0) {
					if err := waitSibling(ctx, index^1, gates[index^1].initial); err != nil {
						result.stopErr, result.stopped = err, true
						return
					}
				}
				var releaseStart func()
				acquireStart := func(call context.Context) error {
					select {
					case startSlots <- struct{}{}:
						active := activeStarts.Add(1)
						for previous := peakStarts.Load(); active > previous; previous = peakStarts.Load() {
							if peakStarts.CompareAndSwap(previous, active) {
								break
							}
						}
						releaseStart = func() { activeStarts.Add(-1); <-startSlots; releaseStart = nil }
						return nil
					case <-call.Done():
						return call.Err()
					}
				}
				defer func() {
					if releaseStart != nil {
						releaseStart()
					}
				}()
				if err := acquireStart(ctx); err != nil {
					result.stopErr, result.stopped = err, true
					return
				}
				coordinateStartup := func(stage string, donor int) bool {
					position := 0
					for overlapStages[position] != stage {
						position++
					}
					activity := activities[donor][0]
					startupOverlap = activity.armOverlap(donor, index, stage, options.reportEvents > 0)
					overlaps[position] = startupOverlap
					if !overlapWaits[position].stage(ctx, "startup-activity-barrier", 2*time.Minute, startupOverlap.await) {
						result.stopErr, result.stopped = overlapWaits[position].stopErr, true
						startupOverlap.disarm()
						return false
					}
					return true
				}
				defer func() {
					if startupOverlap != nil {
						startupOverlap.disarm()
					}
				}()
				if index == 1 && options.enrollEach && !coordinateStartup("enrollment-create", 0) {
					return
				}
				if options.enrollEach && !step("enrollment-create", func(call context.Context) error {
					var err error
					enrollment, err = control.CreateDeploymentPublisherEnrollment(call, CreateDeploymentPublisherEnrollmentRequest{
						DeploymentScope: scope, Selector: request.Deployment, Services: []string{"web"},
						IdempotencyKey: fmt.Sprintf("workflow-%d", index), MaxMembers: 1, Lifetime: time.Hour, Now: time.Now(),
					})
					if err == nil && (enrollment.MaxMembers != 1 || len(enrollment.Services) != 1 || enrollment.Services["web"] != "http") {
						err = errors.New("new enrollment lost its exact single-publisher service scope")
					}
					return err
				}) {
					return
				}
				if !step("enroll", func(call context.Context) error {
					var err error
					*member, err = control.RedeemDeploymentPublisherEnrollment(call, enrollment.Key, keys[index].Public().(publisherproof.PublicKey), time.Now())
					return err
				}) {
					return
				}
				process := fmt.Sprintf("%032x", index+1)
				runtime := func(call context.Context, action string, epoch int64) (PublisherRuntimeResponse, error) {
					r := PublisherRuntimeRequest{PublisherIdentityID: member.PublisherIdentityID, ScopeID: member.DeploymentID,
						ProcessRunID: process, Action: action, ExpectedEpoch: epoch, Audience: "https://control.example/v1/publisher-runtime", Now: time.Now()}
					var err error
					r.Assertion, err = publisherproof.Sign(r.PublisherIdentityID, member.KeyID,
						publisherproof.RuntimeScope(r.ScopeID, action, process, epoch, ""), r.Audience, keys[index], r.Now)
					if err != nil {
						return PublisherRuntimeResponse{}, err
					}
					return other.PublisherRuntime(call, r)
				}
				var started PublisherRuntimeResponse
				if !step("runtime-start", func(call context.Context) error {
					var err error
					started, err = runtime(call, "start", 0)
					if err == nil && (started.Epoch != 1 || started.DeploymentLease == nil) {
						err = errors.New("runtime omitted its epoch or deployment lease")
					}
					return err
				}) {
					return
				}
				var assignment DeploymentPublisherServiceAssignment
				if !step("assignments", func(call context.Context) error {
					assignments, err := control.GetDeploymentPublisherAssignments(call, started.DeploymentLease.AccessToken, time.Now())
					if err != nil {
						return err
					}
					if len(assignments.Services) != 1 || assignments.Services[0].Service != "web" ||
						assignments.Services[0].ServiceID != serviceID {
						return errors.New("deployment did not select exactly web")
					}
					assignment = assignments.Services[0]
					return nil
				}) {
					return
				}
				var access PublisherAccess
				if !step("access", func(call context.Context) error {
					assertion, err := publisherproof.Sign(member.PublisherIdentityID, member.KeyID, assignment.GrantID, publisherTestAudience, keys[index], time.Now())
					if err == nil {
						access, err = other.ExchangePublisherAssertion(call, member.PublisherIdentityID, assignment.GrantID, publisherTestAudience, assertion, "", time.Now())
					}
					return err
				}) {
					return
				}
				var run ServiceRunState
				policy := func(call context.Context, hostname string, denied bool) error {
					got, err := control.ReadPublisherVisitorPolicy(call, visitorscope.Scope{Kind: visitorscope.Service, ID: assignment.ServiceID},
						run.RunID, run.RunNumber, run.Token, 0, time.Now(), hostname)
					if denied {
						if err == nil {
							return errors.New("retired run policy remained authorized")
						}
						// a joined rollback failure must not count as expected denial.
						if err != ErrServiceAccess {
							return fmt.Errorf("retired run policy: expected access denial, got %w", err)
						}
						return nil
					}
					if err == nil && (!got.Policy.Enabled || got.Policy.Hostname != hostname || !got.Policy.ValidUntil.After(time.Now())) {
						err = errors.New("policy lost its hostname, authority or deadline")
					}
					return err
				}
				for _, prefix := range []string{"initial", "recovery"} {
					if prefix == "recovery" {
						if err := acquireStart(ctx); err != nil {
							result.stopErr, result.stopped = err, true
							return
						}
					}
					var prepared ServiceRunPreparation
					var activity *mixedPublisherActivity
					previous := run
					if (prefix == "initial" && index == 1) || (prefix == "recovery" && cohorts && index == 0) {
						donor := index ^ 1
						if !coordinateStartup(prefix+"-prepare", donor) {
							return
						}
					}
					if !step(prefix+"-prepare", func(call context.Context) error {
						var err error
						prepared, err = control.PrepareServiceRun(call, assignment.ServiceID, access.PublisherIdentity,
							fmt.Sprintf("%s-%d", prefix, index), time.Now(), ServiceRunRequest{Metadata: ServiceMetadata{
								Protocol: "http", PublisherPool: true, TrustRevision: assignment.TrustRevision}})
						if err == nil && previous.RunID != "" && (prepared.RunID == previous.RunID || prepared.RunNumber <= previous.RunNumber) {
							err = errors.New("recovery reused a closed run or run number")
						}
						return err
					}) || !step(prefix+"-start", func(call context.Context) error {
						var err error
						run, err = other.StartServiceRun(call, assignment.ServiceID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, time.Now())
						if err == nil {
							runs[index] = append(runs[index], run)
							if run.RunHostname == "" || len(run.Connections) != 2 {
								err = errors.New("run omitted its alias or assignments")
							}
							activity = startMixedPublisherActivity(ctx, watches[selected], run)
							activities[index] = append(activities[index], activity)
						}
						return err
					}) || !step(prefix+"-policy", func(call context.Context) error { return policy(call, canonical, false) }) ||
						!step(prefix+"-alias-policy", func(call context.Context) error { return policy(call, run.RunHostname, false) }) ||
						!step(prefix+"-certificate", func(call context.Context) error {
							_, err := other.markSuppliedServiceCertificateInstalled(call, run.ServiceID, run.RunID, run.Token, run.RunNumber,
								string(certificate.Chain), "", time.Now(), issuer.Roots)
							return err
						}) {
						return
					}
					for slot, connection := range run.Connections {
						lease := f.leases[connection.RelayServiceID].RelayLeaseIdentity
						if !step(fmt.Sprintf("%s-claim-%d", prefix, slot), func(call context.Context) error {
							claim, err := control.ClaimServicePublisherConnection(call, connection.PublisherConnectionID, run.ServiceID,
								run.RunID, run.RunNumber, connection.Revision, connection.Credential, netip.MustParseAddr("127.0.0.1"), lease, time.Now())
							if err == nil && (claim.RunID != run.RunID || claim.RunNumber != run.RunNumber || claim.ConnectionID != connection.PublisherConnectionID) {
								err = errors.New("claim changed the exact run or connection")
							}
							return err
						}) || !step(fmt.Sprintf("%s-ready-%d", prefix, slot), func(call context.Context) error {
							_, err := other.ReadyServicePublisherConnection(call, connection.PublisherConnectionID,
								run.RunID, run.RunNumber, connection.Revision, lease, time.Now())
							return err
						}) {
							return
						}
					}
					// do not hold a startup slot across sibling barriers or live
					// renewal waits; total publishers and concurrent starts differ.
					releaseStart()
					if prefix == "recovery" {
						close(gates[index].recovery)
					}
					if prefix == "recovery" && !step("authority-overlap", func(call context.Context) error {
						// hold one fully claimed sibling before its heartbeat.
						// its partner must revoke first; the survivor then
						// proves fresh run authority after that commit.
						partner := index ^ 1
						if partner >= publishers {
							return nil
						}
						wait := gates[partner].ready
						if index%2 != 0 {
							close(gates[index].ready)
							wait = gates[partner].revoked
						}
						select {
						case <-wait:
							return nil
						case <-gates[partner].finished:
							select {
							case <-wait:
								return nil
							default:
								return errors.New("authority interleaving partner failed before its barrier")
							}
						case <-call.Done():
							return call.Err()
						}
					}) {
						return
					}
					var ready ServiceRunState
					if !step(prefix+"-heartbeat", func(call context.Context) error {
						var err error
						ready, err = control.HeartbeatServiceRun(call, run.ServiceID, run.RunID, run.Token, time.Now(),
							ServiceRunHealth{Healthy: true, StreamCapacity: 64})
						if err == nil && (ready.State != "ready" || ready.RunID != run.RunID || ready.RunNumber != run.RunNumber) {
							err = errors.New("heartbeat lost the ready run")
						}
						return err
					}) || !step(prefix+"-watch", func(call context.Context) error {
						return other.AuthorizeConnectorPeerWatch(call, run.ServiceID, run.RunID, run.RunNumber, run.Token, time.Now())
					}) {
						return
					}
					activity.renew(ctx, other, run, ready)
					if options.reportEvents > 0 {
						activity.report(context.WithValue(ctx, mixedActivityContextKey{}, activity), other, run, options.reportEvents)
						if !step(prefix+"-audit-initial", activity.awaitReport) {
							return
						}
					}
					if prefix == "initial" {
						readiness[index].stages = map[string]mixedStageResult{"offered-to-ready": {
							attempted: true, elapsed: time.Since(offered),
						}}
						close(gates[index].initial)
					}
					if !step(prefix+"-live", activity.await) {
						return
					}
					if prefix == "initial" {
						partner := index ^ 1
						if !step("sibling-initial", func(call context.Context) error {
							if partner >= publishers {
								return nil
							}
							return waitSibling(call, partner, gates[partner].initial)
						}) {
							return
						}
						if cohorts && !step("sibling-recovery", func(call context.Context) error {
							if index%2 == 0 || partner >= publishers {
								return nil
							}
							return waitSibling(call, partner, gates[partner].recovery)
						}) {
							return
						}
						activity.join()
						if options.reportEvents > 0 && !step(prefix+"-audit-replay", func(call context.Context) error {
							return activity.replayReport(call, other, run)
						}) {
							return
						}
						if !step("close", func(call context.Context) error {
							return other.CloseServiceRun(call, run.ServiceID, run.RunID, run.Token, time.Now())
						}) || !step("closed-policy", func(call context.Context) error { return policy(call, run.RunHostname, true) }) {
							return
						}
					} else if options.reportEvents > 0 {
						activity.join()
						if !step(prefix+"-audit-replay", func(call context.Context) error {
							return activity.replayReport(call, other, run)
						}) {
							return
						}
					}
				}
				for _, activity := range activities[index] {
					activity.join()
				}
				if !step("runtime-renew", func(call context.Context) error {
					renewed, err := runtime(call, "renew", started.Epoch)
					if err == nil && (renewed.Epoch != started.Epoch || renewed.DeploymentLease == nil) {
						err = errors.New("runtime renewal changed its epoch or lost its lease")
					}
					return err
				}) || !step("runtime-stop", func(call context.Context) error { _, err := runtime(call, "stop", started.Epoch); return err }) ||
					!step("revoke", func(call context.Context) error {
						return control.RevokeDeploymentPublisher(call, scope, enrollment.DeploymentID, member.PublisherIdentityID, time.Now())
					}) {
					return
				}
				close(gates[index].revoked)
				step("revoked-policy", func(call context.Context) error { return policy(call, run.RunHostname, true) })
			}()
		})
	}
	entered.Wait()
	offered = time.Now()
	close(start)
	workers.Wait()
	for _, watch := range watches {
		watch.join()
	}
	logMixedStage(t, "workflow", summarizeMixedWorkflow(results, names))
	logMixedStage(t, "offered-to-ready", summarizeMixedStage(readiness, "offered-to-ready"))
	reportMixedActivities(t, activities, results)
	for index, stage := range overlapStages {
		logMixedStage(t, "overlap-barrier-"+stage, summarizeMixedStage(overlapWaits[index:index+1], "startup-activity-barrier"))
		if overlaps[index] == nil {
			t.Errorf("stage=%s never coordinated continuous activity with sibling startup", stage)
			continue
		}
		b := overlaps[index]
		err := b.verify(results)
		if err != nil {
			t.Errorf("publisher=%d sibling=%d stage=%s activity overlap: %v", b.publisher, b.sibling, stage, err)
		}
		t.Logf("publisher=%d sibling=%d stage=%s coordinated_activity=%v transaction_overlap_verified=%t",
			b.publisher, b.sibling, stage, b.required, err == nil)
	}
	if options.reportEvents > 0 {
		reportMixedAudits(t, d, activities, results, members, request.TeamID)
	}
	reportMixedWatchComparisons(t, watches)
	for _, name := range names {
		totals := summarizeMixedStage(results, name)
		logMixedStage(t, name, totals)
		for index, result := range results {
			if stage := result.stages[name]; stage.err != nil {
				t.Errorf("publisher=%d stage=%s error=%v", index, name, stage.err)
			}
		}
		if totals.completed != publishers {
			t.Errorf("stage=%s incomplete: completed=%d offered=%d", name, totals.completed, publishers)
		}
	}
	logMixedStage(t, "cleanup-revoke", summarizeMixedStage(cleanup, "revoke"))
	check, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	for index, member := range members {
		if member.PublisherIdentityID == "" {
			continue
		}
		if stage := cleanup[index].stages["revoke"]; !stage.attempted || stage.err != nil {
			t.Errorf("publisher=%d independent cleanup: attempted=%t error=%v", index, stage.attempted, stage.err)
		}
		var retired bool
		err := d.pool.QueryRow(check, `SELECT revoked_at IS NOT NULL AND NOT EXISTS(
			SELECT 1 FROM control.service_runs WHERE publisher_identity_id=$1 AND closed_at IS NULL)
			AND NOT EXISTS(SELECT 1 FROM control.publisher_grants WHERE publisher_identity_id=$1 AND revoked_at IS NULL)
			AND NOT EXISTS(SELECT 1 FROM control.deployment_publisher_leases WHERE publisher_identity_id=$1)
			FROM control.publisher_identities WHERE id=$1`, member.PublisherIdentityID).Scan(&retired)
		if err != nil || !retired {
			t.Errorf("publisher=%d durable retirement failed: retired=%t error=%v", index, retired, err)
		}
		if stage := results[index].stages["runtime-stop"]; stage.attempted && stage.err == nil {
			var stopped bool
			err := d.pool.QueryRow(check, `SELECT stopped_at IS NOT NULL AND lease_expires_at<=stopped_at
				AND epoch=1 AND process_run_id=$2 FROM control.publisher_runtimes WHERE publisher_identity_id=$1`,
				member.PublisherIdentityID, fmt.Sprintf("%032x", index+1)).Scan(&stopped)
			if err != nil || !stopped {
				t.Errorf("publisher=%d runtime stop lost its epoch or deadline: stopped=%t error=%v", index, stopped, err)
			}
		}
		for _, run := range runs[index] {
			var exact bool
			err := d.pool.QueryRow(check, `SELECT service_id=$2 AND publisher_identity_id=$3 AND run_number=$4
				AND run_hostname=$5 AND state='closed' AND ready_at IS NOT NULL
				FROM control.service_runs WHERE id=$1`, run.RunID, serviceID, member.PublisherIdentityID, run.RunNumber, run.RunHostname).Scan(&exact)
			if err != nil || !exact {
				t.Errorf("publisher=%d durable run tuple or lifecycle changed: exact=%t error=%v", index, exact, err)
			}
			// session_open follows the run's closure fence; state retains the
			// last transport observation. closure must preserve each exact tuple.
			for _, connection := range run.Connections {
				var settled bool
				err := d.pool.QueryRow(check, `SELECT NOT session_open AND state='ready'
					AND service_id=$2 AND service_run_id=$3 AND run_number=$4
					AND connection_slot=$5 AND connection_assignment_revision=$6
					FROM control.service_connection_slots WHERE publisher_connection_id=$1`,
					connection.PublisherConnectionID, serviceID, run.RunID, run.RunNumber,
					connection.ConnectionSlot, connection.Revision).Scan(&settled)
				if err != nil || !settled {
					t.Errorf("publisher=%d slot=%d retirement lost its fence or tuple: settled=%t error=%v",
						index, connection.ConnectionSlot, settled, err)
				}
			}
		}
	}
	var totalRuns int
	if err := d.pool.QueryRow(check, `SELECT count(*) FROM control.service_runs WHERE service_id=$1`, serviceID).
		Scan(&totalRuns); err != nil || totalRuns != 2*publishers+options.history {
		t.Errorf("durable workflow runs=%d want=%d error=%v", totalRuns, 2*publishers+options.history, err)
	}
	var conflicts, observations int64
	for index, trace := range traces {
		conflicts += trace.conflicts.Load()
		observations += trace.observations.Load()
		trace.mu.Lock()
		if len(trace.held) != 0 {
			t.Errorf("control=%d instrumentation retained %d borrowed connections after worker cleanup", index, len(trace.held))
		}
		trace.mu.Unlock()
		stats := controls[index].pool.Stat()
		t.Logf("control=%d pool_max=%d waited_acquires=%d canceled_acquires=%d acquire_time=%s",
			index, stats.MaxConns(), stats.EmptyAcquireCount(), stats.CanceledAcquireCount(), stats.AcquireDuration())
	}
	t.Logf("publishers_offered=%d start_parallel=%d peak_starts=%d controls=%d pool_connections=%d admission_active=6 cohorts=%t authority_pairs=%d policy_deadline=2s watch_deadline=3s comparison_deadline=1s command_delay=%s caller_retries=0 SQLSTATE_40001=%d run_observation_attempts=%d enrollment_per_publisher=%t audit_events_per_report=%d retired_publishers=%d ordinary_execution=%t transaction_pooler=%t",
		publishers, min(parallel, publishers), peakStarts.Load(), controlCount, poolConns, cohorts, publishers/2, delay, conflicts, observations,
		options.enrollEach, options.reportEvents, options.history, options.ordinary, options.pooled)
	t.Log("workflow latency spans first through last attempted stage, including authority barriers; queue time, fixture setup and independent cleanup are excluded")
	t.Log("one sibling pair rendezvous at successful BEGIN with scheduled renewal, watch recheck and optional audit; barrier waits retain a startup slot and are reported separately, and call deadlines are unchanged")
	t.Logf("application_pool_connections_per_control=%d application_pool_connections_total=%d transaction_pooler=%t",
		poolConns, controlCount*poolConns, options.pooled)
}

func logMixedStage(t *testing.T, name string, totals mixedStageTotals) {
	t.Helper()
	var p50, p95, maximum time.Duration
	if n := len(totals.latencies); n != 0 {
		p50, p95, maximum = totals.latencies[(n-1)/2], totals.latencies[(n-1)*95/100], totals.latencies[n-1]
	}
	t.Logf("stage=%s offered=%d attempted=%d completed=%d failed=%d canceled=%d unattempted=%d observation_attempts=%d observation_retries=%d client_statements=%d client_exchanges=%d acquisitions=%d acquire_time=%s connection_held_time=%s latency_samples=%d p50=%s p95=%s max=%s",
		name, totals.offered, totals.attempted, totals.completed, totals.failed, totals.canceled, totals.unattempted,
		totals.observations, totals.retries, totals.statements, totals.exchanges, totals.acquisitions, totals.acquireTime, totals.heldTime,
		len(totals.latencies), p50, p95, maximum)
}
