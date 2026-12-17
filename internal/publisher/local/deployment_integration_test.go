package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	controlauthority "github.com/madebyentropy/tnl/internal/control/api/authority"
	controlpublic "github.com/madebyentropy/tnl/internal/control/api/public"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability/inspection"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/publisher/adhoc"
	publisherapp "github.com/madebyentropy/tnl/internal/publisher/app"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherprotocol "github.com/madebyentropy/tnl/internal/publisher/localapi/protocol"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type invocationDiscovery struct {
	available *bool
	failure   error
}

func (d invocationDiscovery) Discovery(context.Context) (controlv1.ControlDiscovery, error) {
	return controlv1.ControlDiscovery{BrowserLoginAvailable: d.available}, d.failure
}

func TestIntegrationDeploymentApplicationUsesSharedRegistrationAndCleanup(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx := t.Context()
	databaseURL := testutil.NewDisposablePostgresDatabaseURL(t, "deployment_app")
	if err := controlstate.Migrate(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
	d, err := controlstate.Open(ctx, databaseURL, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeSimple)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	now := time.Now().UTC()
	session, err := controltest.Session(ctx, d, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	team, actor := session.Identity.Memberships[0].TeamID, session.Identity.Identity.ID
	for i := range 2 {
		name := fmt.Sprintf("invocation-relay-%d", i)
		if _, err := d.RegisterRelay(ctx, controlstate.RelayRegistration{RelayServiceID: name, RelayID: name + "-1", RelayRunID: name + "-run",
			ProtocolVersion: 1, RelayAddress: name + ".example.test:443", TLSServerName: name + ".example.test",
			ConnectorAddress: name + ".example.test:443", ConnectorTLSServerName: name + ".example.test",
			InternalRelayAddress: name + ".internal:9445", ConnectionCapacity: 10, StreamCapacity: 10}, now, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	remote := httptest.NewTLSServer(mux)
	t.Cleanup(remote.Close)
	h, err := controlpublic.NewHandler(controlpublic.Config{
		ControlURL: remote.URL, ManagedDomain: "example.test", ManagedURLMode: naming.ManagedURLModeSimple,
		DNSAutomation: true, OIDCIssuer: "https://identity.fixture.test",
	}, controlpublic.DatabaseStores(d), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", h)
	if _, err = controlauthority.Register(h, controlauthority.Config{ControlURL: remote.URL}, d); err != nil {
		t.Fatal(err)
	}
	if err := d.PrepareVisitorSigningKeys(ctx, remote.URL, now); err != nil {
		t.Fatal(err)
	}
	original := http.DefaultTransport
	http.DefaultTransport = testutil.HTTPClient(t, invocationTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host == remote.URL {
			return remote.Client().Transport.RoundTrip(r)
		}
		return original.RoundTrip(r)
	})).Transport
	t.Cleanup(func() { http.DefaultTransport = original })
	owner, err := clientcontrol.New(remote.URL, remote.Client(), session.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	host := deployment.Host{StateDir: filepath.Join(t.TempDir(), "host"), Name: "office", HTTPClient: remote.Client()}
	pair, err := host.Pair(ctx, remote.URL, team, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApproveIntegration(ctx, team, actor, pair.Setup.Reference, time.Now()); err != nil {
		t.Fatal(err)
	}
	mode := controlv1.Anonymous
	applied, err := owner.ApplyProjectConfiguration(ctx, "shop", controlv1.ApplyProjectConfigurationRequest{
		TeamId: team, Deployment: "production", Via: &pair.Name,
		Source:              &controlv1.GitProjectSource{GitOrigin: "https://example.test/shop.git", ConfigurationPath: "tnl.yml"},
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"web": controlv1.ServiceProtocolHTTP},
		Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Services: map[string]controlv1.ProjectServiceConfiguration{
			"web": {Target: "app", Protocol: new(controlv1.ServiceProtocolHTTP), Public: new(true), Http: &controlv1.ProjectServiceHTTP{
				Access: &controlv1.ProjectHTTPAccess{Mode: &mode},
				Limits: &controlv1.ProjectHTTPApplicationLimits{Total: new(10)},
			}},
		}},
	})
	if err != nil || applied.AssignmentId == nil {
		t.Fatal("assign app", err)
	}
	runtime, err := host.Runtime(ctx, deployment.HostCertificates{})
	if err != nil {
		t.Fatal(err)
	}
	lifetime, stop := context.WithCancel(ctx)
	paired, done := make(chan *deployment.AppPublisher), make(chan error, 1)
	go func() {
		done <- runtime.ServeApps(lifetime, session.Identity.Memberships[0].TeamDisplayName+"/shop", "production", func(ctx context.Context, apps *deployment.AppPublisher) error {
			select {
			case paired <- apps:
				<-ctx.Done()
			case <-ctx.Done():
			}
			return nil
		})
	}()
	var apps *deployment.AppPublisher
	select {
	case apps = <-paired:
	case err := <-done:
		stop()
		t.Fatal("open app publisher", err)
	case <-time.After(10 * time.Second):
		stop()
		t.Fatal("open app publisher timed out", <-done)
	}
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	type publication struct {
		config      publisherservice.RunConfig
		saved       controlv1.Service
		policy      controlv1.VisitorPolicySnapshot
		preparation controlv1.ServiceRunPreparation
	}
	configured := make(chan publisherservice.RunConfig, 1)
	ready := make(chan publication, 2)
	newOwner := func(t *testing.T, sdk *sdkPublisher) *appRuntime {
		t.Helper()
		a, _ := testAppRuntimeWorkers(t, true)
		a.sdkPublisher = sdk
		if sdk == nil {
			if err := controltest.SaveSession(t.Context(), a.state, remote.URL, session); err != nil {
				t.Fatal(err)
			}
			if err := a.state.SaveServer(t.Context(), remote.URL); err != nil {
				t.Fatal(err)
			}
		}
		a.AttachPublication = func(_ context.Context, _ publisherapp.Service, cfg *publisherservice.RunConfig) error {
			configured <- *cfg
			return nil
		}
		// use actual signed service preparation, start, policy and close operations.
		// only relay sockets/certificate readiness are simulated in this registration
		// boundary; the fixture-backed routine test exercises the real HTTP publisher.
		configure := a.workers.Configure
		a.workers.Configure = func(ctx context.Context, service publisherapp.Service) (publisherapp.Configuration, error) {
			configuration, err := configure(ctx, service)
			if err != nil {
				return configuration, err
			}
			cfg := <-configured
			configuration.Service.Run = func(ctx context.Context, _ *clientstate.Tunnel, observe func(uint64, bool) error, _ inspection.Observer) (result error) {
				access, err := cfg.Access(ctx)
				if err != nil {
					return err
				}
				saved, err := cfg.Control.GetPublisherService(ctx, cfg.ServiceID, access)
				if err != nil {
					return err
				}
				key, err := opaqueid.New(opaqueid.IdempotencyPrefix)
				if err != nil {
					return err
				}
				prepared, err := cfg.Control.PrepareServiceRun(ctx, cfg.ServiceID, key, access, publisheridentity.ServiceDeclaration(saved))
				if err != nil {
					return err
				}
				setup, err := cfg.Control.StartServiceRun(ctx, cfg.ServiceID, prepared.ServiceRunId, access, prepared.RunNumber)
				if err != nil {
					return err
				}
				defer func() {
					finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					defer cancel()
					result = errors.Join(result, cfg.Control.CloseServiceRun(finish, cfg.ServiceID, setup.ServiceRunId, credentials.ServiceRunToken(setup.RunToken)))
				}()
				policy, err := d.ReadPublisherVisitorPolicy(ctx, visitorscope.Scope{Kind: visitorscope.Service, ID: saved.Id}, setup.ServiceRunId, setup.RunNumber, setup.RunToken, 0, time.Now())
				if err != nil {
					return err
				}
				for _, routable := range []bool{false, true} {
					if err := observe(uint64(prepared.RunNumber), routable); err != nil {
						return err
					}
				}
				ready <- publication{cfg, saved, policy.Policy, prepared}
				<-ctx.Done()
				return nil
			}
			return configuration, nil
		}
		return a
	}
	a := newOwner(t, nil)
	app := newOwner(t, &sdkPublisher{apps: apps, discovery: runtime.Control})
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app still running") }))
	t.Cleanup(listener.Close)
	for _, named := range []bool{true, false} {
		selected := a
		if named {
			selected = app
		}
		invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
		if err != nil {
			t.Fatal(err)
		}
		endpoint, err := selected.capabilities.Issue(publisherprotocol.CapabilityRequest{Scope: "invocation", InvocationId: &invocation})
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"version": 1, "invocation_id": invocation, "owner": "0123456789abcdef0123456789abcdef", "pid": os.Getpid(), "target": listener.URL}
		if named {
			body["assigned_service"] = "web"
		}
		var registered publisherprotocol.Registration
		if err = publisherprotocol.Call(ctx, endpoint, "POST", "/v1/publications/register", body, &registered); err != nil {
			t.Fatalf("register named=%t: %v", named, err)
		}
		var published publication
		select {
		case published = <-ready:
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not become routable")
		}
		cfg, saved := published.config, published.saved
		if saved.Ephemeral == named || cfg.Target != strings.TrimPrefix(listener.URL, "http://") || cfg.ServiceID != saved.Id ||
			published.policy.Anonymous != named || named && (saved.HttpLimits == nil || saved.HttpLimits.Total == nil || *saved.HttpLimits.Total != 10) ||
			cfg.PublisherIdentityID == "" || cfg.PublisherGrantID == "" || cfg.PublisherKeyID == "" ||
			published.preparation.PublisherIdentityId != cfg.PublisherIdentityID || published.preparation.PublisherGrantId != cfg.PublisherGrantID || published.preparation.PublisherKeyId != cfg.PublisherKeyID {
			t.Fatal("publication changed saved policy or invented a target")
		}
		if named && cfg.PublisherIdentityID != apps.PublisherID || !named && cfg.PublisherIdentityID != selectedInvocationPublisher(t, a, remote.URL) {
			t.Fatal("publication used a different owner")
		}
		encoded, err := json.Marshal(selected.manager.Snapshot())
		if err != nil || strings.Contains(string(encoded), session.AccessToken.String()) || strings.Contains(string(encoded), session.RefreshToken.String()) {
			t.Fatal("credential entered snapshot", err)
		}
		if err = publisherprotocol.Call(ctx, endpoint, "POST", "/v1/unregister", registered, nil); err != nil {
			t.Fatal(err)
		}
		surviving, err := d.GetService(ctx, saved.Id, actor)
		if named && (err != nil || !surviving.Enabled) || !named && !errors.Is(err, controlstate.ErrServiceAccess) {
			t.Fatal("cleanup changed wrong service lifetime", err)
		}
		stillRunning, err := http.Get(listener.URL)
		if err != nil {
			t.Fatal("cleanup stopped app listener", err)
		}
		_ = stillRunning.Body.Close()
		if stillRunning.StatusCode != 200 {
			t.Fatal("app stopped serving")
		}
	}
	for _, discovery := range []struct {
		name      string
		available *bool
		failure   error
	}{
		{name: "available", available: new(true)},
		{name: "disabled", available: new(false)},
		{name: "omitted"},
		{name: "failed", failure: errors.New("discovery unavailable")},
	} {
		t.Run("discovery/"+discovery.name, func(t *testing.T) {
			runtime := appRuntime{sdkPublisher: &sdkPublisher{apps: apps, discovery: invocationDiscovery{discovery.available, discovery.failure}}}
			prepared, err := runtime.prepareAssignedInvocation(t.Context(), publisherprotocol.Invocation{Target: listener.URL, AssignedService: "web"})
			if discovery.failure != nil {
				if !errors.Is(err, discovery.failure) || prepared.Release != nil {
					t.Fatal("discovery failure acquired publication authority or lost its cause", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := prepared.Release(t.Context()); err != nil {
				t.Fatal(err)
			}
			if prepared.Config.BrowserLoginAvailable == nil || *prepared.Config.BrowserLoginAvailable != (discovery.available != nil && *discovery.available) {
				t.Fatal("publication ignored the advertised browser sign-in capability")
			}
		})
	}
	t.Run("failed exchange does not allocate during cleanup", func(t *testing.T) {
		invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"version": 1, "invocation_id": invocation, "owner": "0123456789abcdef0123456789abcdef",
			"pid": os.Getpid(), "target": listener.URL}
		encoded, _ := json.Marshal(body)
		var request publisherprotocol.Invocation
		if err := json.Unmarshal(encoded, &request); err != nil {
			t.Fatal(err)
		}
		transport := http.DefaultTransport
		defer func() { http.DefaultTransport = transport }()
		exchanges, allocations := 0, 0
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		http.DefaultTransport = testutil.HTTPClient(t, invocationTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == strings.TrimPrefix(remote.URL, "https://") && r.URL.Path == "/v1/publisher-token" {
				exchanges++
				if exchanges == 1 {
					cancel()
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Content-Type": {"application/problem+json"}},
						Body: io.NopCloser(strings.NewReader(`{"code":"unavailable","status":503,"title":"retry"}`)), Request: r}, nil
				}
			}
			if r.Method == http.MethodPost && r.URL.Path == "/v1/publisher/services" {
				allocations++
			}
			return transport.RoundTrip(r)
		})).Transport
		if _, err := a.invocation(ctx, request); err == nil || exchanges != 1 || allocations != 0 {
			t.Fatal("pre-attempt failure caused cleanup to create an allocation", err, exchanges, allocations)
		}
	})
	t.Run("lost allocation reply", func(t *testing.T) {
		invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"version": 1, "invocation_id": invocation, "owner": "0123456789abcdef0123456789abcdef",
			"pid": os.Getpid(), "target": listener.URL, "limits": map[string]any{"total": 7}}
		encoded, _ := json.Marshal(body)
		var request publisherprotocol.Invocation
		if err := json.Unmarshal(encoded, &request); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		transport := http.DefaultTransport
		defer func() { http.DefaultTransport = transport }()
		var declarations []string
		var allocated controlv1.Service
		selections := 0
		http.DefaultTransport = testutil.HTTPClient(t, invocationTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/publisher/services/") {
				selections++
				return nil, errors.New("publication selection is unavailable during cleanup")
			}
			if r.Method != http.MethodPost || r.URL.Path != "/v1/publisher/services" {
				return transport.RoundTrip(r)
			}
			data, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			declarations = append(declarations, string(data))
			r.Body = io.NopCloser(bytes.NewReader(data))
			response, err := transport.RoundTrip(r)
			if err == nil && len(declarations) == 1 {
				if err := json.NewDecoder(response.Body).Decode(&allocated); err != nil {
					return nil, err
				}
				_ = response.Body.Close()
				*request.Limits.Total = 99
				cancel()
				return nil, io.ErrUnexpectedEOF
			}
			return response, err
		})).Transport
		if _, err := a.invocation(ctx, request); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("registered allocation lost its response error", err)
		}
		if allocated.Id == "" || len(declarations) != 2 || declarations[0] != declarations[1] || selections != 0 {
			t.Fatal("recovery changed its invocation or declaration", declarations)
		}
		if _, err := d.GetService(t.Context(), allocated.Id, actor); !errors.Is(err, controlstate.ErrServiceAccess) {
			t.Fatal("uncertain allocation was not deleted with its original authority", err)
		}
	})
	t.Run("lost allocation reply and cleanup retry without publication selection", func(t *testing.T) {
		invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"version": 1, "invocation_id": invocation, "owner": "0123456789abcdef0123456789abcdef",
			"pid": os.Getpid(), "target": listener.URL, "limits": map[string]any{"total": 7}}
		encoded, _ := json.Marshal(body)
		var request publisherprotocol.Invocation
		if err := json.Unmarshal(encoded, &request); err != nil {
			t.Fatal(err)
		}
		options, err := invocationOptions(request)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		transport := http.DefaultTransport
		defer func() { http.DefaultTransport = transport }()
		var allocated controlv1.Service
		var declarations, deletions []string
		independent := errors.New("cleanup transport failed")
		selections, exchanges := 0, 0
		http.DefaultTransport = testutil.HTTPClient(t, invocationTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/v1/publisher-token" {
				exchanges++
			}
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/publisher/services/") {
				selections++
				return nil, errors.New("publication selection is unavailable")
			}
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/publisher/services/") {
				deletions = append(deletions, r.URL.Path)
				if len(deletions) == 1 {
					return nil, errors.Join(context.Canceled, independent)
				}
			}
			if r.Method != http.MethodPost || r.URL.Path != "/v1/publisher/services" {
				return transport.RoundTrip(r)
			}
			data, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			declarations = append(declarations, string(data))
			r.Body = io.NopCloser(bytes.NewReader(data))
			response, err := transport.RoundTrip(r)
			if err == nil && len(declarations) == 1 {
				if err := json.NewDecoder(response.Body).Decode(&allocated); err != nil {
					return nil, err
				}
				_ = response.Body.Close()
				cancel()
				return nil, io.ErrUnexpectedEOF
			}
			return response, err
		})).Transport
		options.ControlURL = remote.URL
		options.State, err = a.state.Server(ctx, remote.URL)
		if err != nil {
			t.Fatal(err)
		}
		options.Publisher, err = adhoc.PrepareNamespace(ctx, a.state, options.State, adhoc.NamespaceOptions{Server: remote.URL})
		if err != nil {
			t.Fatal(err)
		}
		expiry := time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
		options.ExpiresAt = &expiry
		prepared, operationErr := adhoc.Prepare(ctx, options)
		if prepared == nil || !errors.Is(operationErr, io.ErrUnexpectedEOF) {
			t.Fatal("uncertain allocation lost its cleanup owner", operationErr)
		}
		if allocated.ExpiresAt == nil || !allocated.ExpiresAt.Equal(expiry) {
			t.Fatal("temporary service extended its fixed deadline")
		}
		cleanup := invocationCleanup(prepared.Cleanup, options.ExpiresAt, nil)
		*request.Limits.Total = 99
		cleanupErr := cleanup(t.Context())
		if combined := errors.Join(operationErr, cleanupErr); !errors.Is(combined, io.ErrUnexpectedEOF) ||
			!errors.Is(combined, independent) || errors.Is(cleanupErr, publisherapp.ErrCleanupPermanent) {
			t.Fatal("cleanup discarded a failure or retired transient ownership", combined)
		}
		if err := cleanup(t.Context()); err != nil {
			t.Fatal("cleanup could not retry its exact observed allocation", err)
		}
		completedExchanges := exchanges
		for range 3 {
			if err := cleanup(t.Context()); err != nil {
				t.Fatal("successful cleanup did not remain terminal", err)
			}
		}
		if allocated.Id == "" || len(declarations) != 2 || declarations[0] != declarations[1] || selections != 0 ||
			len(deletions) != 2 || deletions[0] != "/v1/publisher/services/"+allocated.Id || deletions[0] != deletions[1] || exchanges != completedExchanges {
			t.Fatal("cleanup reselected publication, changed authority, or replayed a completed invocation", declarations, deletions, selections)
		}
		if _, err := d.GetService(t.Context(), allocated.Id, actor); !errors.Is(err, controlstate.ErrServiceAccess) {
			t.Fatal("successful cleanup did not retire the original allocation", err)
		}
	})
	inspect, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer inspect.Close(context.Background())
	for _, lost := range []string{"expired", "revoked"} {
		t.Run(lost, func(t *testing.T) {
			a := newOwner(t, nil)
			invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
			if err != nil {
				t.Fatal(err)
			}
			endpoint, err := a.capabilities.Issue(publisherprotocol.CapabilityRequest{Scope: "invocation", InvocationId: &invocation})
			if err != nil {
				t.Fatal(err)
			}
			body := map[string]any{
				"version": 1, "invocation_id": invocation, "owner": "0123456789abcdef0123456789abcdef", "pid": os.Getpid(), "target": listener.URL,
			}
			var registered publisherprotocol.Registration
			if err := publisherprotocol.Call(ctx, endpoint, "POST", "/v1/publications/register", body, &registered); err != nil {
				t.Fatal(err)
			}
			var published publication
			select {
			case published = <-ready:
			case <-time.After(5 * time.Second):
				t.Fatal("temporary publication worker did not become routable")
			}
			if lost == "expired" {
				if _, err := inspect.Exec(ctx, `UPDATE control.publisher_grants SET created_at=$2::timestamptz - interval '1 second', expires_at=$2 WHERE id=$1`, published.config.PublisherGrantID, now.Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
			} else if err := d.RevokePublisherIdentity(ctx, team, published.config.PublisherIdentityID, actor, time.Now()); err != nil {
				t.Fatal(err)
			}
			var response *publisherprotocol.ResponseError
			if err := publisherprotocol.Call(ctx, endpoint, "POST", "/v1/unregister", registered, nil); !errors.As(err, &response) || response.Code != "runtime.publication_cleanup_failed" {
				t.Fatal("permanent deletion denial was not reported", err)
			}
			if _, found := a.manager.ServiceForRegistration(registered.RegistrationID); found {
				t.Fatal("captured expired or revoked authority retained local ownership")
			}
			if err := a.manager.RetirementError(); !errors.Is(err, publisherapp.ErrCleanupPermanent) || !errors.Is(err, clientauthority.ErrUnauthenticated) {
				t.Fatal("owner retirement lost its authorization failure", err)
			}
			if _, err := d.GetService(ctx, published.saved.Id, actor); err != nil {
				t.Fatal("local retirement silently bypassed failed remote deletion", err)
			}
		})
	}
}
