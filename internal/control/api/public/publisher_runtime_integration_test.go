package public

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	controlauthority "github.com/madebyentropy/tnl/internal/control/api/authority"
	controlProxy "github.com/madebyentropy/tnl/internal/control/proxy"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	processidentity "github.com/madebyentropy/tnl/internal/publisher/processidentity"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// runtimeHTTPTransport runs the actual router/proxy without dialing a fixture IP.
type runtimeHTTPTransport struct {
	mu           sync.Mutex
	handler      http.Handler
	peer, source string
}

func (c *runtimeHTTPTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	h, peer, source := c.handler, c.peer, c.source
	c.mu.Unlock()
	r = r.Clone(r.Context())
	r.RemoteAddr = peer
	r.Header.Set("X-Forwarded-For", source)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Real-IP", "1.1.1.1")
	r.Header.Set("Forwarded", "for=1.1.1.1;proto=https")
	r.Header.Set("Fly-Client-IP", "1.1.1.1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result(), nil
}

func (c *runtimeHTTPTransport) set(h http.Handler, peer, source string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handler, c.peer, c.source = h, peer, source
}

// publication heartbeat behavior has its own tests. this adapter isolates the
// existing heartbeat's runtime renewal while keeping the real signed HTTP/DB path.
type runtimeNativeControl struct{ *clientcontrol.Client }

var _ interface {
	HeartbeatServiceRun(context.Context, string, string, credentials.ServiceRunToken, controlv1.ServiceRunHeartbeat) (controlv1.ServiceRunState, error)
} = (*runtimeNativeControl)(nil)

func (*runtimeNativeControl) HeartbeatServiceRun(context.Context, string, string, credentials.ServiceRunToken, controlv1.ServiceRunHeartbeat) (controlv1.ServiceRunState, error) {
	return controlv1.ServiceRunState{}, nil
}

func TestIntegrationPublisherRuntimeHTTPObservation(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx := t.Context()
	dsn := testutil.NewDisposablePostgresDatabaseURL(t, "runtime_http")
	if err := controlstate.Migrate(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	d, err := controlstate.Open(ctx, dsn, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	now := time.Now().UTC()
	session, err := controltest.Session(ctx, d, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	m := session.Identity.Memberships[0]
	const server = "https://control.example"
	h, err := NewHandler(Config{ControlURL: server}, DatabaseStores(d), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = controlauthority.Register(h, controlauthority.Config{ControlURL: server}, d); err != nil {
		t.Fatal(err)
	}
	proxy, err := (controlProxy.Config{Origin: server, TrustedPeers: []string{"10.0.0.0/24"}, Mode: "single-xff"}).Handler(h)
	if err != nil {
		t.Fatal(err)
	}
	transport := &runtimeHTTPTransport{handler: proxy, peer: "10.0.0.2:1234", source: "8.8.8.8"}
	httpClient := testutil.HTTPClient(t, transport)
	owner, err := clientcontrol.New(server, httpClient, session.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	client, err := clientcontrol.New(server, httpClient, "")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := clientauthority.New(server, httpClient, "")
	if err != nil {
		t.Fatal(err)
	}
	deployment := "remote"
	host := controltest.PairHost(t, d, m.TeamID, session.Identity.Identity.ID)
	applied, err := owner.ApplyProjectConfiguration(ctx, "egress", controlv1.ApplyProjectConfigurationRequest{Deployment: deployment, Via: &host.Name, ServiceDeclarations: controlv1.ProjectServiceDeclarations{"api": "http", "db": "postgres"}, TeamId: m.TeamID, Source: &testProjectSource, Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Services: map[string]controlv1.ProjectServiceConfiguration{"api": {Target: "api.internal:3000"}, "db": {Target: "db.internal:5432", Protocol: new(controlv1.Postgres)}}}})
	if err != nil {
		t.Fatal(err)
	}
	member, key := host.PublisherWithKey(t, d, "egress", deployment)
	read := func(id string) *controlv1.PublisherRuntimeStatus {
		t.Helper()
		page, err := owner.ListPublisherIdentities(ctx, m.TeamID, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range page.Identities {
			if p.Id == id {
				return p.Runtime
			}
		}
		t.Fatal("publisher missing from authorized status")
		return nil
	}
	if read(member.ID) != nil {
		t.Fatal("registration recorded operator egress")
	}
	runtime, err := processidentity.New(client, server, member.ID, member.KeyID, member.GrantID, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runtime.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	first := read(member.ID)
	if first == nil || first.AddressFamily != "ipv4" || !first.Active {
		t.Fatalf("proxy source: %+v", first)
	}
	transport.set(proxy, "10.0.0.2:1234", "8.8.4.4")
	previous, err := client.GetAssignedEnvironment(ctx, member.Token)
	if err != nil || len(previous.Services) != 2 {
		t.Fatal("missing assigned bindings", err)
	}
	if !reflect.DeepEqual(read(member.ID), first) {
		t.Fatal("assignment read overwrote the process observation")
	}
	if _, err = owner.RenameDeployment(ctx, "egress", deployment, controlv1.RenameDeploymentRequest{TeamId: m.TeamID, Name: "live", ExpectedRevision: applied.Revision}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(read(member.ID), first) {
		t.Fatal("rename lost immutable observation")
	}
	transport.set(proxy, "10.0.0.2:1234", "2606:4700:4700::1111")
	if _, err = runtime.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	current := read(member.ID)
	if current.AddressFamily != "ipv6" {
		t.Fatalf("IPv6 NAT change: %+v", current)
	}
	for _, tc := range []struct{ peer, source string }{{"10.2.0.1:1234", "8.8.4.4"}, {"10.0.0.2:1234", "8.8.4.4, 1.1.1.1"}} {
		transport.set(proxy, tc.peer, tc.source)
		if _, err = runtime.Renew(ctx); err == nil {
			t.Fatal("invalid proxy accepted", tc)
		}
		transport.set(proxy, "10.0.0.2:1234", "8.8.8.8")
		if !reflect.DeepEqual(read(member.ID), current) {
			t.Fatal("rejected proxy wrote observation")
		}
	}
	// direct HTTPS trusts its socket peer; forwarded claims remain inert.
	transport.set(h, "8.8.4.4:1234", "1.1.1.1")
	if _, err = runtime.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	if s := read(member.ID); s.AddressFamily != "ipv4" {
		t.Fatal("spoofed direct forwarding headers won", s)
	}
	transport.set(proxy, "10.0.0.2:1234", "127.0.0.1")
	if _, err = runtime.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	if s := read(member.ID); s.AddressFamily != "unknown" || !s.Active {
		t.Fatal("local workflow failed", s)
	}
	if _, err = client.ListPublisherIdentities(ctx, m.TeamID, ""); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
		t.Fatal("anonymous status", err)
	}
	if _, err = owner.ListPublisherIdentities(ctx, "team_other", ""); !errors.Is(err, clientcontrol.ErrNotFound) {
		t.Fatal("cross-team status", err)
	}
	if _, err = client.GetProjectConfiguration(ctx, m.TeamID, "egress", deployment); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
		t.Fatal("anonymous project status", err)
	}
	project, err := owner.GetProjectConfiguration(ctx, m.TeamID, "egress", "live")
	if err != nil || project.Publishers == nil || len(*project.Publishers) != 2 {
		t.Fatal("server status missing assigned services", err)
	}
	live, err := owner.IntegrationPublishers(ctx, m.TeamID, host.ID)
	if err != nil || len(live) != 1 {
		t.Fatal("expected one live host publisher", err)
	}
	for _, p := range *project.Publishers {
		if p.Publisher == nil || p.State != "preparing" || *p.Publisher != live[0].Publisher {
			t.Fatal("both services should show the same preparing publisher")
		}
	}
	metadata, err := owner.GetProjectPublicMetadata(ctx, m.TeamID, "egress")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(metadata)
	if bytes.Contains(encoded, []byte("process_run_id")) || bytes.Contains(encoded, []byte("control_observed")) {
		t.Fatal("runtime leaked into project metadata")
	}
	// a publication proof cannot start or replace a runtime, even for this identity.
	proof, err := publisherproof.Sign(member.ID, member.KeyID, member.GrantID, server+"/v1/publisher-token", key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.PublisherRuntime(ctx, controlv1.PublisherRuntimeRequest{PublisherIdentityId: member.ID, ScopeId: member.GrantID, ProcessRunId: strings.Repeat("e", 32), ExpectedEpoch: 1, Action: controlv1.RuntimeStart, Assertion: proof}); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
		t.Fatal("verification proof started runtime", err)
	}
	if err = runtime.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if s := read(member.ID); s.Active || s.StoppedAt == nil {
		t.Fatal("stop not visible", s)
	}
	// one disposable process owns both bindings, including after a rename.
	transport.set(proxy, "10.0.0.2:1234", "8.8.8.8")
	task := host.Publisher(t, d, "egress", "live")
	env, err := client.GetAssignedEnvironment(ctx, task.Token)
	if err != nil || env.Name != "live" || applied.AssignmentId == nil || env.AssignmentId != *applied.AssignmentId || len(env.Services) != 2 ||
		task.ID == member.ID || task.GrantID == member.GrantID || env.AssignmentId != previous.AssignmentId {
		t.Fatal("replacement lost a target or changed assignment", err)
	}
	for _, service := range env.Services {
		if service.GrantId != task.GrantID {
			t.Fatal("replacement did not own both targets")
		}
	}
	if s := read(member.ID); s.Active || s.Epoch != 1 {
		t.Fatal("replacement resumed the old runtime", s)
	}

	// an HTTP service's installed identity uses the same signed lifecycle. the
	// existing native heartbeat performs renewal, not token exchange/preflight.
	httpService, err := owner.CreateService(ctx, m.TeamID, "installed-http", "runtime-http",
		controlv1.ServiceMetadata{Protocol: controlv1.ServiceProtocolHTTP},
		&controlv1.ProjectServiceConfiguration{Target: "app"})
	if err != nil {
		t.Fatal(err)
	}
	pe, err := owner.CreatePublisherEnrollment(ctx, controlv1.CreatePublisherEnrollmentRequest{TeamId: m.TeamID, Name: "installed", Kind: "installed", ServiceId: &httpService.Id})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := authority.RedeemPublisherEnrollment(ctx, pe.EnrollmentKey, pub)
	if err != nil {
		t.Fatal(err)
	}
	runtimeControl := &runtimeNativeControl{client}
	native, err := publisheridentity.NewNative(publisheridentity.NativeControl{Services: runtimeControl, Runtime: runtimeControl}, authority, identity, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = native.Access(ctx); err != nil {
		t.Fatal(err)
	}
	if read(identity.ClientId) != nil {
		t.Fatal("installed provisioning observed the laptop")
	}
	installed, err := native.RemoteRuntime(server)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = installed.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	native.WithRuntime(installed)
	transport.set(proxy, "10.0.0.2:1234", "::ffff:8.8.4.4")
	if _, err = native.HeartbeatServiceRun(ctx, httpService.Id, "run", credentials.ServiceRunToken("test"), controlv1.ServiceRunHeartbeat{Healthy: true, StreamCapacity: 64}); err != nil {
		t.Fatal(err)
	}
	if s := read(identity.ClientId); s.AddressFamily != "ipv4" {
		t.Fatal("installed heartbeat missed egress", s)
	}
	before := read(identity.ClientId)
	transport.set(proxy, "10.0.0.2:1234", "1.1.1.1")
	if _, err = native.Access(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(read(identity.ClientId), before) {
		t.Fatal("installed verification overwrote egress")
	}
	replacement, err := native.RemoteRuntime(server)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = replacement.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = native.HeartbeatServiceRun(ctx, httpService.Id, "old-run", credentials.ServiceRunToken("test"), controlv1.ServiceRunHeartbeat{Healthy: true, StreamCapacity: 64}); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("old installed heartbeat escaped fence", err)
	}
	if err = installed.Stop(ctx); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("old stop escaped fence", err)
	}
	if err = replacement.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if s := read(identity.ClientId); s.Active || s.AddressFamily != "ipv4" || s.Epoch != 2 {
		t.Fatal("installed stop lost last evidence", s)
	}
	service, err := owner.CreateService(ctx, m.TeamID, "installed-db", "installed-db", controlv1.ServiceMetadata{Protocol: controlv1.Postgres, TrustRevision: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pe, err = owner.CreatePublisherEnrollment(ctx, controlv1.CreatePublisherEnrollmentRequest{TeamId: m.TeamID, Name: "installed-private", Kind: "installed", ServiceId: &service.Id})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err = publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity, err = authority.RedeemPublisherEnrollment(ctx, pe.EnrollmentKey, pub)
	if err != nil {
		t.Fatal(err)
	}
	runtimeControl = &runtimeNativeControl{client}
	native, err = publisheridentity.NewNative(publisheridentity.NativeControl{Services: runtimeControl, Runtime: runtimeControl}, authority, identity, priv)
	if err != nil {
		t.Fatal(err)
	}
	installed, err = native.RemoteRuntime(server)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = installed.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	native.WithRuntime(installed)
	transport.set(proxy, "10.0.0.2:1234", "2606:4700:4700::1111")
	if _, err = native.HeartbeatServiceRun(ctx, service.Id, "service-run", credentials.ServiceRunToken("test"), controlv1.ServiceRunHeartbeat{Healthy: true, StreamCapacity: 64}); err != nil {
		t.Fatal(err)
	}
	if s := read(identity.ClientId); s.AddressFamily != "ipv6" || !s.Active {
		t.Fatal("private installed heartbeat missed egress", s)
	}
	if err = owner.RevokePublisherIdentity(ctx, m.TeamID, identity.ClientId); err != nil {
		t.Fatal(err)
	}
	before = read(identity.ClientId)
	if before.Active || before.AddressFamily != "ipv6" {
		t.Fatal("revocation lost historical evidence or retained liveness")
	}
	if _, err = installed.Renew(ctx); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
		t.Fatal("revoked runtime wrote", err)
	}
	if !reflect.DeepEqual(read(identity.ClientId), before) {
		t.Fatal("failed authentication changed revoked observation")
	}
}
