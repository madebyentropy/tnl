package public

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	awsstack "github.com/madebyentropy/tnl/deploy/aws"
	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationHostPublisherHTTP(t *testing.T) {
	f := newCompanyHTTPFixture(t, "host_registration")
	session := f.basic("owner")
	team := session.Identity.Memberships[0].TeamId
	f.d.ConfigureProjectPublisherLimits(map[string]int{team + "/sample": 2})
	origin := f.server.URL
	h, err := NewHandler(Config{ControlURL: origin, ManagedURLMode: naming.ManagedURLModeGenerated, DNSAutomation: true}, DatabaseStores(f.d), f.d, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.mux.Handle("/", h)
	owner, err := clientcontrol.New(origin, f.server.Client(), credentials.AccessToken(session.AccessToken))
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := clientcontrol.New(origin, f.server.Client(), "")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := clientauthority.New(origin, f.server.Client(), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_, host, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, process, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Second)
	report := controlv1.IntegrationInstallation{Team: team, Spec: controlv1.IntegrationSpec{Provider: "host", Compute: "host", Name: "office"}}
	report.Evidence, err = integrationproof.HostInstallation(origin, report, host, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, modify := range []func(*controlv1.IntegrationInstallation){
		func(r *controlv1.IntegrationInstallation) { r.Spec.Name = "different" },
		func(r *controlv1.IntegrationInstallation) { r.OnDemand = new(false) },
		func(r *controlv1.IntegrationInstallation) { r.Evidence.HostAssertion = "" },
		func(r *controlv1.IntegrationInstallation) { r.Evidence.Aws = &controlv1.AWSIntegrationProof{} },
		func(r *controlv1.IntegrationInstallation) {
			r.Evidence, _ = integrationproof.HostInstallation("https://other.test", report, host, now)
		},
		func(r *controlv1.IntegrationInstallation) {
			r.Evidence, _ = integrationproof.HostInstallation(origin, report, host, now.Add(-time.Minute))
		},
	} {
		bad := report
		modify(&bad)
		if _, err := publisher.ReportIntegrationInstallation(ctx, bad); err == nil {
			t.Fatal("accepted invalid installation proof")
		}
	}
	ref, err := publisher.ReportIntegrationInstallation(ctx, report)
	if err != nil || ref.SetupUrl != origin+"/setup/"+ref.Reference {
		t.Fatal("installation did not return the review URL", err)
	}
	if again, err := publisher.ReportIntegrationInstallation(ctx, report); err != nil || again != ref {
		t.Fatal("retry replaced installation", err)
	}
	request := func(at time.Time, installation, worker publisherproof.PrivateKey) controlv1.IntegrationPublisherRequest {
		t.Helper()
		body, err := integrationproof.Registration(origin, ref.Reference, nil, worker, at)
		if err != nil {
			t.Fatal(err)
		}
		body.Evidence, err = integrationproof.HostPublisher(origin, body, installation, at)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	before := request(now, host, process)
	if _, err := publisher.RegisterIntegrationPublisher(ctx, before); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("unapproved host registered")
	}
	approved, err := f.d.ApproveIntegration(state.WithControlPrincipal(ctx, f.principal(session)), team, session.Identity.Identity.Id, ref.Reference, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []controlv1.IntegrationPublisherRequest{request(now, process, host), request(now, host, host), request(now.Add(-time.Minute), host, process)} {
		if _, err := publisher.RegisterIntegrationPublisher(ctx, bad); err == nil {
			t.Fatal("accepted unpaired, reused, or expired signing key")
		}
	}
	warm, err := publisher.RegisterIntegrationPublisher(ctx, before)
	if err != nil || len(warm.Assignments) != 0 || !warm.ExpiresAt.Equal(now.Add(2*time.Minute)) {
		t.Fatal("warm publisher lease", err)
	}
	inventory, err := owner.IntegrationPublishers(ctx, team, approved.ID)
	if err != nil || len(inventory) != 1 || inventory[0].Publisher != warm.DisplayId || inventory[0].State != "idle" || inventory[0].Services != 0 || inventory[0].Connections != 0 {
		t.Fatal("missing idle publisher", inventory, err)
	}
	response, err := f.server.Client().Get(origin + "/v1/integrations/" + approved.ID + "/publishers?team_id=" + team)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("anonymous publisher inventory", response.StatusCode, response.Header.Get("Cache-Control"))
	}
	protocol := controlv1.Postgres
	save := controlv1.ApplyProjectConfigurationRequest{TeamId: team, Source: &testProjectSource, Deployment: "production", Via: &report.Spec.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"orders": protocol}, Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{},
			Webhooks: map[string]controlv1.ProjectWebhook{}, Services: map[string]controlv1.ProjectServiceConfiguration{"orders": {Protocol: &protocol, Target: "orders.internal:5432"}}}}
	save.ServiceDeclarations["web"] = controlv1.ServiceProtocolHTTP
	save.Configuration.Services["web"] = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "app", Public: new(true),
		Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: new(controlv1.Anonymous)}, Limits: &controlv1.ProjectHTTPApplicationLimits{Total: new(10)}}}
	saved, err := owner.ApplyProjectConfiguration(ctx, "sample", save)
	if err != nil {
		t.Fatal("assign", err)
	}
	lease, err := publisher.RegisterIntegrationPublisher(ctx, request(now.Add(5*time.Second), host, process))
	if err != nil || lease.PublisherIdentityId != warm.PublisherIdentityId || lease.KeyId != warm.KeyId || !lease.ExpiresAt.After(warm.ExpiresAt) ||
		len(lease.Assignments) != 1 || lease.Assignments[0].AssignmentId != *saved.AssignmentId ||
		lease.Team == "" || lease.Assignments[0].Project != "sample" || lease.Assignments[0].Name != "production" {
		t.Fatal("renewal failed to reconcile", err)
	}
	if _, err := publisher.RegisterIntegrationPublisher(ctx, before); err == nil {
		t.Fatal("older proof renewed lease")
	}
	inventory, err = owner.IntegrationPublishers(ctx, team, approved.ID)
	if err != nil || len(inventory) != 1 || inventory[0].Publisher != warm.DisplayId || inventory[0].State != "preparing" || inventory[0].Services != 1 {
		t.Fatal("missing assigned publisher", inventory, err)
	}
	grant := lease.Assignments[0].GrantId
	if _, err := authority.ExchangePublisherAssertion(ctx, lease.PublisherIdentityId, grant, lease.KeyId, host); err == nil {
		t.Fatal("installation key replaced process key")
	}
	token, err := authority.ExchangePublisherAssertion(ctx, lease.PublisherIdentityId, grant, lease.KeyId, process)
	if err != nil {
		t.Fatal("publisher token", err)
	}
	env, err := publisher.GetAssignedEnvironment(ctx, token)
	if err != nil || env.AssignmentId != *saved.AssignmentId || env.Name != "production" || len(env.Services) != 1 ||
		env.Services[0].Configuration.Target != "orders.internal:5432" {
		t.Fatal("missing assigned service", err)
	}
	_, appKey, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	selection := controlv1.IntegrationAppSelection{Team: lease.Team, Project: "sample", Environment: "production"}
	app, err := integrationproof.Registration(origin, ref.Reference, &selection, appKey, now)
	if err != nil {
		t.Fatal(err)
	}
	// a browser must round-trip to the paired host before registering.
	app.Evidence, err = integrationproof.HostPublisher(origin, app, host, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, modify := range []func(*controlv1.IntegrationPublisherRequest){
		func(r *controlv1.IntegrationPublisherRequest) { r.App = nil },
		func(r *controlv1.IntegrationPublisherRequest) { r.App.Environment = "staging" },
		func(r *controlv1.IntegrationPublisherRequest) { r.Evidence = request(now, host, appKey).Evidence },
		func(r *controlv1.IntegrationPublisherRequest) { r.Assertion = request(now, host, appKey).Assertion },
	} {
		bad, changed := app, selection
		bad.App = &changed
		modify(&bad)
		if _, err := publisher.RegisterIntegrationPublisher(ctx, bad); err == nil {
			t.Fatal("both process and host must sign the same app selection")
		}
	}
	appLease, err := publisher.RegisterIntegrationPublisher(ctx, app)
	if err != nil || len(appLease.Assignments) != 1 || appLease.Assignments[0].AssignmentId != *saved.AssignmentId {
		t.Fatal("app lease", err)
	}
	if !appLease.ExpiresAt.Equal(now.Add(2 * time.Minute)) {
		t.Fatal("countersigning extended the process lease", appLease.ExpiresAt)
	}
	_, extraKey, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	extra, err := integrationproof.Registration(origin, ref.Reference, &selection, extraKey, now)
	if err != nil {
		t.Fatal(err)
	}
	extra.Evidence, err = integrationproof.HostPublisher(origin, extra, host, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.RegisterIntegrationPublisher(ctx, extra); !errors.Is(err, clientcontrol.ErrRateLimited) {
		t.Fatal("a third publisher must wait for project capacity", err)
	}
	appToken, err := authority.ExchangePublisherAssertion(ctx, appLease.PublisherIdentityId, appLease.Assignments[0].GrantId, appLease.KeyId, appKey)
	if err != nil {
		t.Fatal(err)
	}
	apps, err := publisher.GetAssignedEnvironment(ctx, appToken)
	if err != nil || apps.AssignmentId != *saved.AssignmentId || len(apps.Services) != 1 || apps.Services[0].Service != "web" {
		t.Fatal("app publisher must receive just the app listener", err)
	}
	web := apps.Services[0].ServiceId
	native, err := identity.NewAssignedService(publisher, authority, appKey, team, appLease.PublisherIdentityId, appLease.KeyId, appLease.Assignments[0].GrantId, web)
	if err != nil {
		t.Fatal(err)
	}
	service, err := native.SavedService(ctx)
	if err != nil || service.Ephemeral || service.HttpLimits == nil || service.HttpLimits.Total == nil || *service.HttpLimits.Total != 10 {
		t.Fatal("app lost its saved limits", err)
	}
	other := env.Services[0].ServiceId
	if _, _, err := native.ForService(ctx, other); !errors.Is(err, identity.ErrScope) {
		t.Fatal("app selected a socket service", err)
	}
	if _, err := publisher.GetPublisherService(ctx, other, appToken); !errors.Is(err, clientcontrol.ErrNotFound) {
		t.Fatal("control exposed a socket service to an app", err)
	}
	if _, err := publisher.GetPublisherService(ctx, web, token); !errors.Is(err, clientcontrol.ErrNotFound) {
		t.Fatal("control exposed an app to a socket publisher", err)
	}
	if err := native.DeleteAllocatedService(ctx, web); !errors.Is(err, identity.ErrScope) {
		t.Fatal("app deleted a saved service", err)
	}
	checkNativePublicationPolicy(t, f, native, service, true)
	if _, err := publisher.RegisterIntegrationPublisher(ctx, request(now.Add(time.Second), host, appKey)); err == nil {
		t.Fatal("renewal broadened the app key into a host publisher")
	}
	selection.Environment = "staging"
	changed, err := integrationproof.Registration(origin, ref.Reference, &selection, appKey, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	changed.Evidence, err = integrationproof.HostPublisher(origin, changed, host, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.RegisterIntegrationPublisher(ctx, changed); err == nil {
		t.Fatal("renewal accepted a different signed environment")
	}
	if _, err := owner.RetireProject(ctx, "sample", controlv1.RetireProjectJSONRequestBody{TeamId: team, ExpectedRevision: saved.Revision}); err != nil {
		t.Fatal(err)
	}
	for _, access := range []string{token, appToken} {
		if _, err := publisher.GetAssignedEnvironment(ctx, access); err == nil {
			t.Fatal("retired environment still visible")
		}
	}
	inventory, err = owner.IntegrationPublishers(ctx, team, approved.ID)
	if err != nil || len(inventory) != 2 {
		t.Fatal("lost a live publisher", inventory, err)
	}
	for _, p := range inventory {
		if p.State != "idle" || p.Services != 0 || p.Publisher != warm.DisplayId && p.Publisher != appLease.DisplayId {
			t.Fatal("retired assignment kept services in the publisher inventory", inventory)
		}
	}
}

func TestIntegrationBrowserPairing(t *testing.T) {
	t.Run("operator", func(t *testing.T) { testIntegrationBrowserPairing(t, false) })
	t.Run("hosted", func(t *testing.T) { testIntegrationBrowserPairing(t, true) })
}

func testIntegrationBrowserPairing(t *testing.T, hosted bool) {
	f := newCompanyHTTPFixture(t, "integration_setup")
	owner := f.basic("owner")
	team := owner.Identity.Memberships[0].TeamId
	actor := owner.Identity.Identity.Id
	ctx := state.WithControlPrincipal(t.Context(), f.principal(owner))
	builds := awsstack.Catalog{"us-west-2": {Bucket: "regional-artifacts", Pairing: strings.Repeat("1", 64), Launcher: strings.Repeat("3", 64), Repository: "tnl", Image: strings.Repeat("2", 64)}}
	api, err := NewHandler(Config{ControlURL: f.server.URL, ManagedDomain: "example.test", OIDCIssuer: f.issuer.URL, OIDCClientID: "tnl-control",
		AWSIntegrations: builds, HostedAWSBuilds: hosted,
		OIDCScopes: []string{"openid"}, HTTPClient: f.issuer.Client(), AccessTokenLifetime: time.Hour}, DatabaseStores(f.d), f.d, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.mux.Handle("/", api)
	spec := state.IntegrationSpec{Provider: "aws", Compute: "ecs", Name: "production", AccountID: "123456789012", Region: "us-west-2"}
	i, err := f.d.CreateIntegration(ctx, team, actor, spec, f.now)
	if err != nil {
		t.Fatal(err)
	}
	path := "/setup/" + i.ID
	var cookie *http.Cookie
	call := func(method, path, origin, binding string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, f.server.URL+path, strings.NewReader(url.Values{"binding": {binding}}.Encode()))
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: status %d, want %d", method, w.Code, status)
		}
		return w
	}
	call("POST", path, f.server.URL, "", 403)
	call("GET", "/setup/unknown", "", "", 404)
	start := call("GET", path, "", "", 302)
	cookie = start.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("missing browser cookie protections")
	}
	location, err := start.Result().Location()
	if err != nil || location.Path != "/authorize" || !strings.HasPrefix(location.Query().Get("state"), integrationStatePrefix) {
		t.Fatal("missing setup authorization")
	}
	client := *f.issuer.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.PostForm(f.issuer.URL+"/authorize", location.Query())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	callback, err := res.Location()
	if err != nil || callback.Path != browserCallbackPath {
		t.Fatal("missing callback")
	}
	call("GET", browserCallbackPath+"?state=integration.invalid&code=wrong", "", "", 403)
	complete := call("GET", callback.RequestURI(), "", "", 303)
	if complete.Header().Get("Location") != path {
		t.Fatal("sign-in lost setup")
	}
	cookie = complete.Result().Cookies()[0]
	call("GET", callback.RequestURI(), "", "", 403)
	page := call("GET", path, "", "", 200)
	if page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), "Waiting") || strings.Contains(page.Body.String(), "<form") {
		t.Fatal("pending setup permitted approval")
	}
	digest := awsstack.Digest()
	if hosted {
		template, err := builds.ConsoleTemplate()
		if err != nil {
			t.Fatal(err)
		}
		digest = fmt.Sprintf("%x", sha256.Sum256(template))
	}
	for _, want := range []string{"Review permissions", "us-west-2.console.aws.amazon.com", "param_Registration=" + i.ID, digest + ".yaml", "download=terraform", "download=pulumi"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("missing %s", want)
		}
	}
	download := call("GET", path+"?download=cloudformation", "", "", 200)
	if strings.Contains(page.Body.String(), "param_ImageDigest=") == hosted || strings.Contains(download.Body.String(), "RegionalBuilds:") != hosted {
		t.Fatal("console and download did not select the expected regional builds")
	}
	if download.Header().Get("Content-Disposition") != `attachment; filename="tnl-production.yaml"` || !strings.Contains(download.Body.String(), i.ID) || strings.Contains(download.Body.String(), cookie.Value) {
		t.Fatal("expected a prefilled template without sign-in credentials")
	}
	call("GET", path+"?download=unknown", "", "", 404)
	proof := state.VerifiedInstallation{IntegrationSpec: spec, TeamID: team, RequestedIntegrationID: i.ID, ResourceID: "stack-one", RuntimeIdentity: "task-role", LauncherARN: "launcher-one", VerifiedAt: f.now, ApproveBefore: f.now.Add(time.Hour)}
	review := func() string {
		t.Helper()
		if _, err := f.d.RecordVerifiedInstallation(ctx, proof, proof.VerifiedAt); err != nil {
			t.Fatal(err)
		}
		page := call("GET", path, "", "", 200)
		if !strings.Contains(page.Body.String(), proof.LauncherARN) || !strings.Contains(page.Body.String(), "Startup from zero is disabled") {
			t.Fatal("warm installation did not disclose the approved launcher")
		}
		binding := regexp.MustCompile(`name="binding" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
		if len(binding) != 2 || !strings.Contains(page.Body.String(), proof.ResourceID) || !strings.Contains(page.Body.String(), proof.RuntimeIdentity) || !strings.Contains(page.Body.String(), spec.AccountID) || strings.Contains(page.Body.String(), cookie.Value) {
			t.Fatal("missing review or exposed browser credential")
		}
		return binding[1]
	}
	first := review()
	call("GET", path+"?download=terraform", "", "", 404)
	call("POST", path, "https://other.example", first, 403)
	proof.ResourceID = "stack-two"
	proof.VerifiedAt = time.Now()
	second := review()
	call("POST", path, f.server.URL, first, 403)
	call("POST", path, f.server.URL, second, 303)
	call("POST", path, f.server.URL, second, 403)
	paired := call("GET", path, "", "", 200)
	if !strings.Contains(paired.Body.String(), "Paired.") || strings.Contains(paired.Body.String(), "<form") {
		t.Fatal("setup did not finish")
	}
}

func TestIntegrationTeamInfrastructureHTTP(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx := t.Context()
	url := testutil.NewDisposablePostgresDatabaseURL(t, "team_infrastructure")
	if err := state.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	d, err := state.Open(ctx, url, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeSimple)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	now := time.Now().UTC()
	session, err := controltest.Session(ctx, d, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	member := session.Identity.Memberships[0]
	team := member.TeamID
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	h, err := NewHandler(Config{ControlURL: server.URL, ManagedURLMode: naming.ManagedURLModeSimple,
		HostedAWSBuilds: true, AWSIntegrations: awsstack.Catalog{"us-west-2": {}}}, DatabaseStores(d), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", h)
	owner, err := clientcontrol.New(server.URL, server.Client(), session.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	anon, err := clientcontrol.New(server.URL, server.Client(), "")
	if err != nil {
		t.Fatal(err)
	}
	spec := controlv1.IntegrationSpec{Name: "aws-projects", Provider: "aws", Compute: "ecs", Region: "us-west-2", AccountId: "123456789012"}
	if _, err := anon.CreateIntegration(ctx, team, spec); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
		t.Fatal("anonymous creation", err)
	}
	unsupported := spec
	unsupported.Region = "us-east-1"
	_, err = owner.CreateIntegration(ctx, team, unsupported)
	if problem, ok := errors.AsType[*clientcontrol.ProblemError](err); !ok || problem.Status != http.StatusBadRequest || problem.Problem.Code != controlv1.InvalidRequest {
		t.Fatal("reserved an integration without regional builds", err)
	}
	i, err := owner.CreateIntegration(ctx, team, spec)
	if err != nil || i.Paired || i.CanUse || i.Spec != spec {
		t.Fatal("pending setup", err)
	}
	protocol := controlv1.Postgres
	body := controlv1.ApplyProjectConfigurationRequest{TeamId: team, Source: &testProjectSource, Deployment: "production", Via: &spec.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"orders": protocol},
		Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Webhooks: map[string]controlv1.ProjectWebhook{},
			Services: map[string]controlv1.ProjectServiceConfiguration{"orders": {Protocol: &protocol, TargetDiscovery: &controlv1.ProjectTargetDiscovery{Type: "rds", Instance: new("orders")}}}}}
	if _, err := owner.ApplyProjectConfiguration(ctx, "example", body); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("push before approval", err)
	}
	installation := state.VerifiedInstallation{TeamID: team, RequestedIntegrationID: i.IntegrationId,
		IntegrationSpec: state.IntegrationSpec{Name: spec.Name, Provider: "aws", Compute: "ecs", Region: spec.Region, AccountID: spec.AccountId},
		ResourceID:      "arn:aws:cloudformation:us-west-2:123456789012:stack/production/instance", RuntimeIdentity: "arn:aws:iam::123456789012:role/publisher",
		LauncherARN: "arn:aws:lambda:us-west-2:123456789012:function:launch", VerifiedAt: now, ApproveBefore: now.Add(time.Hour)}
	ref, err := d.RecordVerifiedInstallation(ctx, installation, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anon.GetIntegrationSetup(ctx, team, ref); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
		t.Fatal("anonymous review", err)
	}
	// even an administrator's bearer token cannot substitute for browser approval.
	req := httptest.NewRequest(http.MethodPost, server.URL+"/v1/integration-setups/"+ref+"?team_id="+team, nil)
	req.Header.Set("Authorization", "Bearer "+session.AccessToken.String())
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unexpected approval endpoint: %d", w.Code)
	}
	review, err := owner.GetIntegrationSetup(ctx, team, ref)
	if err != nil || review.IntegrationId == nil || *review.IntegrationId != i.IntegrationId || review.Spec != spec || review.RuntimeIdentity != installation.RuntimeIdentity || review.ResourceId != installation.ResourceID || review.LauncherArn == nil || *review.LauncherArn != installation.LauncherARN || review.OnDemand == nil || *review.OnDemand {
		t.Fatal("installation review", err)
	}
	paired, err := d.ApproveIntegration(ctx, team, session.Identity.Identity.ID, ref, time.Now())
	if err != nil || !paired.Paired || !paired.CanUse || i.IntegrationId != paired.ID {
		t.Fatal("approval", err)
	}
	if _, err := owner.GetIntegrationSetup(ctx, team, ref); err == nil {
		t.Fatal("approved setup is still pending")
	}
	saved, err := owner.ApplyProjectConfiguration(ctx, "example", body)
	if err != nil || saved.AssignmentId == nil || saved.Via == nil || *saved.Via != spec.Name || saved.Configuration.Services["orders"].TargetDiscovery.Region != spec.Region {
		t.Fatal("push via integration", err)
	}
	if err := owner.RemoveIntegration(ctx, team, i.IntegrationId); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("removed assigned integration", err)
	}
	if err := owner.RenameIntegration(ctx, team, i.IntegrationId, "shared"); err != nil {
		t.Fatal(err)
	}
	if err := owner.SetIntegrationUse(ctx, team, i.IntegrationId, member.ID, false); err != nil {
		t.Fatal(err)
	}
	page, err := owner.ListIntegrations(ctx, controlv1.ListIntegrationsParams{TeamId: team})
	if err != nil || len(page.Integrations) != 1 || page.Integrations[0].Spec.Name != "shared" || page.Integrations[0].CanUse {
		t.Fatal("inventory did not reflect use revocation", err)
	}
	body.Via = new("shared")
	if _, err := owner.ApplyProjectConfiguration(ctx, "example", body); err == nil {
		t.Fatal("push after use revocation")
	}
	if err := owner.SetIntegrationUse(ctx, team, i.IntegrationId, member.ID, true); err != nil {
		t.Fatal(err)
	}
	again, err := owner.ApplyProjectConfiguration(ctx, "example", body)
	if err != nil || again.AssignmentId == nil || *again.AssignmentId != *saved.AssignmentId || again.Revision != saved.Revision {
		t.Fatal("unchanged push replaced assignment", err)
	}
	if _, err := owner.RetireProject(ctx, "example", controlv1.RetireProjectJSONRequestBody{TeamId: team, ExpectedRevision: saved.Revision}); err != nil {
		t.Fatal(err)
	}
	if err := owner.RemoveIntegration(ctx, team, i.IntegrationId); err != nil {
		t.Fatal("retired project retained assignment", err)
	}
}
