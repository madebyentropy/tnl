//go:build !js || !wasm

package deployment

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/service"
	publisherdiscovery "github.com/madebyentropy/tnl/internal/publisher/target/discovery"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type runtimeFixture struct {
	identity.ServiceControl
	mu       sync.Mutex
	key      publisherproof.PublicKey
	app      bool
	lease    controlv1.IntegrationPublisherLease
	saved    func(*controlv1.Service)
	envs     map[string]controlv1.AssignedEnvironment
	renewErr error
	stall    string
	checks   atomic.Int32
	finished atomic.Bool
}

func (*runtimeFixture) ControlURL() string { return "https://control.example.test" }

func (f *runtimeFixture) FinishPublisherActivation(_ context.Context, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.lease.Assignments) != 1 || token != f.lease.Assignments[0].GrantId {
		return ErrAssignment
	}
	f.finished.Store(true)
	return nil
}

func (f *runtimeFixture) ExchangePublisherAssertion(ctx context.Context, id, grant, key string, private publisherproof.PrivateKey) (string, error) {
	token, err := f.ExchangePublisherToken(ctx, id, grant, key, private)
	return token.AccessToken, err
}

func (f *runtimeFixture) RegisterIntegrationPublisher(_ context.Context, r controlv1.IntegrationPublisherRequest) (controlv1.IntegrationPublisherLease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks.Add(1)
	key, until, err := integrationproof.VerifyProcess(f.ControlURL(), r, time.Now())
	if err != nil || f.key != nil && !bytes.Equal(key, f.key) {
		return controlv1.IntegrationPublisherLease{}, ErrAssignment
	}
	if f.key == nil {
		f.key = key
		f.app = r.App != nil
	}
	lease := f.lease
	lease.Assignments = slices.Clone(lease.Assignments)
	if f.app {
		if r.App == nil || r.App.Team != "acme" || r.App.Project != "checkout" || r.App.Environment != "production" {
			return controlv1.IntegrationPublisherLease{}, ErrAssignment
		}
		lease.Assignments = lease.Assignments[:1]
	}
	lease.ExpiresAt = until.Add(2*time.Minute - publisherproof.AssertionLifetime)
	return lease, f.renewErr
}

func (f *runtimeFixture) ExchangePublisherToken(_ context.Context, id, grant, key string, private publisherproof.PrivateKey) (authorityv1.PublisherTokenResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pub, err := private.PublicKey()
	if err != nil || !bytes.Equal(pub, f.key) || id != f.lease.PublisherIdentityId || key != f.lease.KeyId {
		return authorityv1.PublisherTokenResponse{}, ErrAssignment
	}
	return authorityv1.PublisherTokenResponse{AccessToken: grant, GrantId: grant, TokenType: "Bearer", ExpiresIn: 60}, nil
}

func (f *runtimeFixture) GetAssignedEnvironment(ctx context.Context, token string) (controlv1.AssignedEnvironment, error) {
	if f.stall == token {
		<-ctx.Done()
		return controlv1.AssignedEnvironment{}, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	env, ok := f.envs[token]
	if !ok {
		return env, clientcontrol.ErrUnauthenticated
	}
	if f.app {
		env.Services = slices.DeleteFunc(slices.Clone(env.Services), func(s controlv1.DeploymentPublisherServiceAssignment) bool {
			return s.Configuration.Target != "app"
		})
	}
	return env, nil
}

func (f *runtimeFixture) GetPublisherService(_ context.Context, id, token string) (controlv1.Service, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.envs[token].Services {
		if a.ServiceId == id {
			saved := controlv1.Service{Id: id, TeamId: f.lease.TeamId, Protocol: *a.Configuration.Protocol, Enabled: true, TrustRevision: a.TrustRevision}
			if f.saved != nil {
				f.saved(&saved)
			}
			return saved, nil
		}
	}
	return controlv1.Service{}, identity.ErrScope
}

func runtimeForTest(t *testing.T, count int) (IntegrationRuntime, *runtimeFixture) {
	t.Helper()
	id := func(prefix string) string {
		v, err := opaqueid.New(prefix)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	f := &runtimeFixture{lease: controlv1.IntegrationPublisherLease{
		TeamId: id(opaqueid.TeamPrefix), PublisherIdentityId: id(opaqueid.PublisherIdentityPrefix),
		KeyId: id(opaqueid.PublisherIdentityKeyPrefix), DisplayId: "p-abcdefghijkl", Assignments: []controlv1.IntegrationPublisherAssignment{},
	}, envs: map[string]controlv1.AssignedEnvironment{}}
	for range count {
		a := controlv1.IntegrationPublisherAssignment{AssignmentId: id(opaqueid.IntegrationAssignmentPrefix), GrantId: id(opaqueid.PublisherGrantPrefix), EnvironmentId: id("dpl_")}
		f.lease.Assignments = append(f.lease.Assignments, a)
		f.envs[a.GrantId] = controlv1.AssignedEnvironment{Project: "checkout", Name: "production", Revision: 1, AssignmentId: a.AssignmentId, EnvironmentId: a.EnvironmentId,
			Services: []controlv1.DeploymentPublisherServiceAssignment{{Service: "orders", ServiceId: id(opaqueid.ServicePrefix), TrustRevision: 1, GrantId: a.GrantId,
				Configuration: controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.Postgres), Target: "orders.internal:5432"}}}}
	}
	return IntegrationRuntime{IntegrationProcess: IntegrationProcess{Control: f, Authority: f, Reference: id(opaqueid.IntegrationSetupPrefix),
		Certificates: certificatestore.FileRecords{}, Evidence: func(context.Context, string, controlv1.IntegrationPublisherRequest, time.Time) (controlv1.IntegrationEvidence, error) {
			return controlv1.IntegrationEvidence{}, nil
		},
	}}, f
}

func TestDisposableAppPublisherFollowsAssignmentNotNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 2)
		f.lease.Team = "acme"
		a := &f.lease.Assignments[0]
		a.Project, a.Name = "checkout", "production"
		other := f.lease.Assignments[1]
		// reading an unrelated environment would fail this process.
		delete(f.envs, other.GrantId)
		env := f.envs[a.GrantId]
		app := env.Services[0]
		app.Service, app.ServiceId = "web", "svc_0123456789abcdefghijkl"
		app.Configuration = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "app"}
		env.Services = append(env.Services, app)
		f.envs[a.GrantId] = env
		started := make(chan *AppPublisher, 1)
		joined := make(chan error, 1)
		cleanup := errors.New("independent app cleanup")
		r.apps = &appOwner{team: "acme", project: "checkout", environment: "production", serve: func(ctx context.Context, apps *AppPublisher) error {
			started <- apps
			<-ctx.Done()
			return cleanup
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { joined <- r.serve(ctx, nil) }()
		owner := <-started
		denied := func(name string) {
			t.Helper()
			if _, err := owner.Prepare(ctx, name); !errors.Is(err, identity.ErrScope) {
				t.Fatal("service outside current app selection", name, err)
			}
		}
		denied("orders")
		web, err := owner.Prepare(ctx, "web")
		if err != nil || web.Config.ServiceID != app.ServiceId || web.Config.PublisherGrantID != a.GrantId || web.Config.CertificateStore == nil {
			t.Fatal("incorrect service selection", err)
		}
		denied("web")
		f.mu.Lock()
		f.lease.Team, a.Name = "renamed", "stable"
		env.Name, env.Revision = a.Name, env.Revision+1
		env.Services = slices.Clone(env.Services)
		env.Services[1].PreferredRegions = &[]string{"aws:us-west-2"}
		f.envs[a.GrantId] = env
		f.mu.Unlock()
		<-time.After(31 * time.Second)
		synctest.Wait()
		if web.Authority.Err() != nil || f.checks.Load() < 2 {
			t.Fatal("rename or placement preference interrupted a running app")
		}
		if err := web.Release(ctx); err != nil {
			t.Fatal(err)
		}
		change := func(target string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			env.Revision++
			env.Services = slices.Clone(env.Services)
			env.Services[1].Configuration.Target = target
			f.envs[a.GrantId] = env
		}
		change("http://127.0.0.1:3000")
		denied("web") // the watch has not refreshed yet.
		change("app")
		web, err = owner.Prepare(ctx, "web")
		if err != nil || !slices.Equal(web.Config.PreferredRegions, []string{"aws:us-west-2"}) {
			t.Fatal("new app did not use current placement", err)
		}
		change("http://127.0.0.1:3000")
		<-time.After(4 * time.Second)
		synctest.Wait()
		if web.Authority.Err() == nil {
			t.Fatal("changed target kept its old app worker")
		}
		change("app")
		<-time.After(4 * time.Second)
		synctest.Wait()
		denied("web") // the old worker has not joined.
		if err := web.Release(ctx); err != nil {
			t.Fatal(err)
		}
		web, err = owner.Prepare(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.lease.Team, a.Name, a.AssignmentId = "acme", "production", "ia_0123456789abcdefghijkl"
		f.mu.Unlock()
		<-time.After(31 * time.Second)
		synctest.Wait()
		if web.Authority.Err() == nil || len(joined) == 0 {
			t.Fatal("a replacement assignment inherited the old app")
		}
		if err := <-joined; !errors.Is(err, ErrAssignment) || !errors.Is(err, cleanup) {
			t.Fatal("lost authority or cleanup failure", err)
		}
	})
}

func TestDisposableRuntimeLeavesAppListenersToTheSDK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 1)
		a := f.lease.Assignments[0]
		env := f.envs[a.GrantId]
		app := env.Services[0]
		app.Service, app.ServiceId = "web", "svc_0123456789abcdefghijkl"
		app.Configuration = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "app"}
		env.Services = append(env.Services, app)
		f.envs[a.GrantId] = env
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		joined, started := make(chan error, 1), make(chan string, 2)
		go func() {
			joined <- r.serve(ctx, func(ctx context.Context, a controlv1.DeploymentPublisherServiceAssignment, _ service.RunConfig, _ *identity.Native) error {
				started <- a.Service
				<-ctx.Done()
				return ctx.Err()
			})
		}()
		synctest.Wait()
		if len(started) != 1 || <-started != "orders" {
			t.Fatal("host must publish only socket targets")
		}
		cancel()
		if err := <-joined; err != nil {
			t.Fatal(err)
		}
	})
}

func TestDisposableRuntimeReconcilesIndependentAssignments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 3)
		a, b, c := f.lease.Assignments[0], f.lease.Assignments[1], f.lease.Assignments[2]
		f.stall = c.GrantId
		f.renewErr = clientcontrol.ErrStatusConflict
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var observed atomic.Pointer[IntegrationStatus]
		r.Observe = func(s IntegrationStatus) { observed.Store(&s) }
		starts, joins := make(chan string, 8), make(chan string, 8)
		finish := make(chan struct{})
		serve := func(ctx context.Context, s controlv1.DeploymentPublisherServiceAssignment, cfg service.RunConfig, n *identity.Native) error {
			id := observability.IdentityFromContext(ctx)
			store := cfg.CertificateStore.(assignmentCertificates)
			if id.ServiceID != s.ServiceId || n.PublisherGrantID() != s.GrantId || n.PublisherIdentityID() != id.PublisherIdentityID ||
				store.team != id.TeamID || cfg.State != nil || store.assignment == "" || store.publisher != id.PublisherIdentityID {
				t.Error("worker not scoped to assignment")
			}
			starts <- s.GrantId
			cfg.ObserveReadiness(service.RunStatus{Ready: true})
			<-ctx.Done()
			if s.GrantId == a.GrantId && s.TrustRevision == 1 {
				<-finish
			}
			joins <- s.GrantId
			return ctx.Err()
		}
		done := make(chan error, 1)
		go func() { done <- r.serve(ctx, serve) }()
		synctest.Wait()
		if status := observed.Load(); len(starts) != 0 || f.checks.Load() != 1 || status == nil || !status.PendingApproval || status.Current {
			t.Fatal("unapproved process started a worker")
		}
		f.mu.Lock()
		f.renewErr = nil
		f.mu.Unlock()
		<-time.After(11 * time.Second)
		synctest.Wait()
		if status := observed.Load(); status == nil || status.Ready != 2 || status.Current || len(starts) != 2 {
			t.Fatal("a slow assignment blocked its siblings", status)
		}
		<-starts
		<-starts
		f.mu.Lock()
		env := f.envs[a.GrantId]
		env.Services = append([]controlv1.DeploymentPublisherServiceAssignment(nil), env.Services...)
		env.Services[0].TrustRevision++
		env.Revision++
		f.envs[a.GrantId] = env
		f.mu.Unlock()
		<-time.After(32 * time.Second)
		synctest.Wait()
		if status := observed.Load(); status.Ready != 1 || f.checks.Load() < 3 || len(starts) != 0 || len(joins) != 0 {
			t.Fatal("replacement started before join or stalled renewal", status)
		}
		close(finish)
		if <-joins != a.GrantId || <-starts != a.GrantId {
			t.Fatal("wrong service replaced")
		}
		synctest.Wait()
		f.mu.Lock()
		delete(f.envs, b.GrantId)
		f.mu.Unlock()
		if <-joins != b.GrantId {
			t.Fatal("revocation stopped unrelated assignment")
		}
		synctest.Wait()
		f.mu.Lock()
		f.lease.Assignments = []controlv1.IntegrationPublisherAssignment{a}
		f.mu.Unlock()
		<-time.After(31 * time.Second)
		synctest.Wait()
		if status := observed.Load(); status.Assignments != 1 || status.Ready != 1 || !status.Current || len(joins) != 0 || len(starts) != 0 {
			t.Fatal("failed to retire only removed assignments", status)
		}
		cancel()
		if err := <-done; err != nil || len(joins) != 1 || <-joins != a.GrantId || observed.Load().Current {
			t.Fatal("shutdown did not join", err)
		}
	})
}

func TestDisposableRuntimeJoinsOnlyChangedHTTPWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 1)
		grant := f.lease.Assignments[0].GrantId
		env := f.envs[grant]
		web := env.Services[0]
		web.Service = "web"
		web.Configuration = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP),
			Target: "https://web.internal:3000", TargetTls: &controlv1.ProjectTargetTLS{Hostname: "web.internal"}}
		api := web
		api.Service = "api"
		var err error
		api.ServiceId, err = opaqueid.New(opaqueid.ServicePrefix)
		if err != nil {
			t.Fatal(err)
		}
		env.Services = []controlv1.DeploymentPublisherServiceAssignment{api, web}
		f.envs[grant] = env
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		starts := make(chan controlv1.DeploymentPublisherServiceAssignment, 8)
		joins := make(chan controlv1.DeploymentPublisherServiceAssignment, 8)
		done := make(chan error, 1)
		go func() {
			done <- r.serve(ctx, func(ctx context.Context, binding controlv1.DeploymentPublisherServiceAssignment, cfg service.RunConfig, _ *identity.Native) error {
				starts <- binding
				cfg.ObserveReadiness(service.RunStatus{Ready: true})
				<-ctx.Done()
				joins <- binding
				return ctx.Err()
			})
		}()
		synctest.Wait()
		if len(starts) != 2 {
			t.Fatal("expected two independent workers")
		}
		first, second := <-starts, <-starts
		if first.ServiceId == second.ServiceId {
			t.Fatal("started the same service twice")
		}
		for _, change := range []string{"target", "trust", "policy"} {
			previous := web
			switch change {
			case "target":
				web.Configuration.Target = "https://replacement.internal:3000"
			case "trust":
				web.Configuration.TargetTls = &controlv1.ProjectTargetTLS{Hostname: "replacement.internal"}
				web.TrustRevision++
			case "policy":
				web.Configuration.Http = &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: new(controlv1.Anonymous)}}
			}
			env.Revision++
			env.Services = []controlv1.DeploymentPublisherServiceAssignment{api, web}
			f.mu.Lock()
			f.envs[grant] = env
			f.mu.Unlock()
			// allow replacement and three more polls under the same lease.
			<-time.After(16 * time.Second)
			synctest.Wait()
			if len(joins) != 1 || !reflect.DeepEqual(<-joins, previous) || len(starts) != 1 || !reflect.DeepEqual(<-starts, web) {
				t.Fatal("expected only the changed web worker to restart", change)
			}
		}
		cancel()
		if err := <-done; err != nil || len(joins) != 2 {
			t.Fatal("shutdown did not join both workers", err)
		}
	})
}

func TestDisposableRuntimeWaitsForChangedCloudBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 2)
		grant := f.lease.Assignments[0].GrantId
		env := f.envs[grant]
		binding := env.Services[0]
		binding.Configuration.Target = ""
		binding.Configuration.TargetDiscovery = &controlv1.ProjectTargetDiscovery{Type: controlv1.Rds, Region: "us-east-1", Instance: new("orders")}
		update := func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			env.Revision++
			env.Services = []controlv1.DeploymentPublisherServiceAssignment{binding}
			f.envs[grant] = env
		}
		update()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var attempts, sibling atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- r.serve(ctx, func(ctx context.Context, s controlv1.DeploymentPublisherServiceAssignment, cfg service.RunConfig, _ *identity.Native) error {
				if s.GrantId != grant {
					sibling.Add(1)
				} else {
					switch attempts.Add(1) {
					case 1:
						return &publisherdiscovery.Error{Kind: publisherdiscovery.NotReady}
					case 2:
						return &publisherdiscovery.Error{Kind: publisherdiscovery.Changed}
					default:
						if *s.Configuration.TargetDiscovery.Instance != "replacement" {
							t.Error("accepted a new cloud identity without a changed selector")
						}
					}
				}
				cfg.ObserveReadiness(service.RunStatus{Ready: true})
				<-ctx.Done()
				return ctx.Err()
			})
		}()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		env.Name = "renamed"
		binding.PreferredRegions = &[]string{"us-west-2"}
		update()
		time.Sleep(35 * time.Second)
		synctest.Wait()
		if attempts.Load() != 2 || sibling.Load() != 1 || f.checks.Load() < 2 {
			t.Fatal("retry or renewal disturbed a fenced binding or its sibling")
		}
		binding.Configuration.TargetDiscovery = &controlv1.ProjectTargetDiscovery{Type: controlv1.Rds, Region: "us-east-1", Instance: new("replacement")}
		update()
		time.Sleep(4 * time.Second)
		synctest.Wait()
		cancel()
		if err := <-done; err != nil || attempts.Load() != 3 || sibling.Load() != 1 {
			t.Fatal("a new selector did not start exactly one replacement", err)
		}
	})
}

func TestDisposableRuntimeLeaseFencesWorkAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 1)
		blocked := make(chan struct{})
		r.Observe = func(s IntegrationStatus) {
			if s.Ready != 0 {
				<-blocked
			}
		}
		closed := make(chan error, 1)
		cleanup := errors.New("close failed")
		done := make(chan error, 1)
		go func() {
			done <- r.serve(t.Context(), func(ctx context.Context, _ controlv1.DeploymentPublisherServiceAssignment, cfg service.RunConfig, _ *identity.Native) error {
				cfg.ObserveReadiness(service.RunStatus{Ready: true})
				<-ctx.Done()
				closed <- context.Cause(cfg.ShutdownContext)
				return errors.Join(ctx.Err(), cleanup)
			})
		}()
		synctest.Wait()
		f.mu.Lock()
		f.renewErr = clientcontrol.ErrUnavailable
		f.mu.Unlock()
		start := time.Now()
		if cause := <-closed; !errors.Is(cause, ErrPublisherExpired) || time.Since(start) != 2*time.Minute {
			t.Fatal("lost lease deadline", cause, time.Since(start))
		}
		close(blocked)
		if err := <-done; !errors.Is(err, ErrPublisherExpired) || !errors.Is(err, cleanup) {
			t.Fatal("lost independent cleanup error", err)
		}
	})
}

func TestDisposableRuntimeDrainsAllRunsOnSameDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 2)
		withdraw := make(chan time.Time)
		r.Withdraw = withdraw
		finish := make(chan struct{})
		draining := make(chan time.Time, 2)
		starts := make(chan struct{}, 4)
		done := make(chan error, 1)
		go func() {
			done <- r.serve(t.Context(), func(ctx context.Context, _ controlv1.DeploymentPublisherServiceAssignment, cfg service.RunConfig, _ *identity.Native) error {
				starts <- struct{}{}
				select {
				case until := <-cfg.Withdraw:
					draining <- until
				case <-ctx.Done():
					return ctx.Err()
				}
				select {
				case <-finish:
					return nil
				case <-ctx.Done():
					return errors.New("admitted visitor interrupted")
				}
			})
		}()
		<-starts
		<-starts
		until := time.Now().Add(time.Hour)
		withdraw <- until
		for range 2 {
			if !(<-draining).Equal(until) {
				t.Fatal("different deadlines")
			}
		}
		<-time.After(3*time.Minute + time.Second)
		synctest.Wait()
		if f.checks.Load() < 6 || len(done) != 0 || len(starts) != 0 {
			t.Fatal("drain lost authority or started new work")
		}
		close(finish)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestDisposableRuntimeActivationBoundUntilLastJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 1)
		r.ActivationID = "act_0123456789abcdefghijkl"
		r.AssignmentID = f.lease.Assignments[0].AssignmentId
		withdraw := make(chan time.Time)
		r.Withdraw = withdraw
		started, closing, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- r.serve(t.Context(), func(ctx context.Context, _ controlv1.DeploymentPublisherServiceAssignment, cfg service.RunConfig, _ *identity.Native) error {
				close(started)
				<-cfg.Withdraw
				close(closing)
				<-closed
				return ctx.Err()
			})
		}()
		<-started
		withdraw <- time.Now().Add(3 * time.Minute)
		<-closing
		<-time.After(90 * time.Second)
		if f.finished.Load() || f.checks.Load() < 3 {
			t.Fatal("guest lost authority before cleanup")
		}
		close(closed)
		if err := <-done; err != nil || !f.finished.Load() {
			t.Fatal("guest failed to relinquish its activation", err)
		}
	})
}

func TestDisposableRuntimeRejectsInvalidLease(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*IntegrationRuntime, *controlv1.IntegrationPublisherLease)
	}{
		{"invalid display ID", func(_ *IntegrationRuntime, l *controlv1.IntegrationPublisherLease) {
			l.DisplayId = l.PublisherIdentityId
		}},
		{"missing assignments", func(_ *IntegrationRuntime, l *controlv1.IntegrationPublisherLease) { l.Assignments = nil }},
		{"duplicate grant", func(_ *IntegrationRuntime, l *controlv1.IntegrationPublisherLease) {
			l.Assignments[1].GrantId = l.Assignments[0].GrantId
		}},
		{"unknown environment", func(_ *IntegrationRuntime, l *controlv1.IntegrationPublisherLease) {
			l.Assignments[1].EnvironmentId = "production"
		}},
		{"different activation assignment", func(r *IntegrationRuntime, l *controlv1.IntegrationPublisherLease) {
			r.ActivationID = "act_0123456789abcdefghijkl"
			r.AssignmentID = l.Assignments[1].AssignmentId
			l.Assignments = l.Assignments[:1]
		}},
		{"additional activation assignment", func(r *IntegrationRuntime, l *controlv1.IntegrationPublisherLease) {
			r.ActivationID = "act_0123456789abcdefghijkl"
			r.AssignmentID = l.Assignments[0].AssignmentId
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, f := runtimeForTest(t, 2)
			test.edit(&r, &f.lease)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := r.serve(ctx, func(context.Context, controlv1.DeploymentPublisherServiceAssignment, service.RunConfig, *identity.Native) error {
				t.Error("worker started outside its scope")
				cancel()
				return nil
			})
			if !errors.Is(err, ErrAssignment) || f.finished.Load() {
				t.Fatal("invalid registration accepted", err)
			}
		})
	}
}
