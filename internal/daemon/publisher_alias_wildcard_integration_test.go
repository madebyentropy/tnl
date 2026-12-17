package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/client/auth"
	controlclient "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	connectorsession "github.com/madebyentropy/tnl/internal/connector/session"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	controldns "github.com/madebyentropy/tnl/internal/control/dns"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type wildcardCertificates struct {
	records            certificatestore.Records
	origin, assignment string
}

func registeredConnector(t *testing.T, f *privateSeparatedFixture, project, environment, deploymentID, service string) *connectorsession.Deployment {
	t.Helper()
	public, private, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := controlv1.RegisterDeploymentCredentialRequest{
		Name: "connector", PublicKey: base64.RawURLEncoding.EncodeToString(public),
		ExpiresIn: 600, DeploymentIds: new([]string{deploymentID}),
	}
	request.Permissions.Connect = new(controlv1.DeploymentCredentialServiceSelection{service})
	approval, err := f.identity.routes.RegisterDeploymentCredential(t.Context(), f.identity.teamID, project, "connector", request)
	if err != nil {
		t.Fatal(err)
	}
	token, err := (auth.DeploymentCredential{Version: 2, Algorithm: publisherproof.Algorithm, ControlURL: f.controlConfig.ControlOrigin(), Team: "acme", Approval: approval, PrivateKey: base64.RawURLEncoding.EncodeToString(private)}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	sdk, err := connectorsession.NewDeployment(connectorsession.DeploymentOptions{
		Project: "acme/" + project, Deployment: environment, Credential: token, Services: []string{service},
	}, f.publicHTTP)
	if err != nil {
		t.Fatal(err)
	}
	return sdk
}

func (c wildcardCertificates) CertificatesForPublisher(team, _ string, plan controlv1.CertificatePlan) (*certificatestore.CertificateCache, error) {
	return certificatestore.NewShared(c.records, c.origin, team, c.assignment, plan)
}

func publisherCustomDomain(t *testing.T, f *privateSeparatedFixture, domainName string) string {
	t.Helper()
	ctx := t.Context()
	f.dns.mu.Lock()
	f.dns.customDomain = domainName
	f.dns.mu.Unlock()
	if err := f.database.EnsurePrimaryIngressPool(ctx, []string{"127.0.0.1"}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	person, err := f.identity.authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := f.database.ClaimTeamDomain(ctx, controlstate.ClaimDomainRequest{
		TeamID: f.identity.teamID, IdentityID: person.Identity.Id, Domain: domainName,
		IdempotencyKey: domainName, RequestDigest: sha256.Sum256([]byte(domainName)),
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	privateWait(t, 5*time.Second, func(ctx context.Context) (bool, error) {
		authority, err := f.database.GetDNSAuthority(ctx, domain.DNSAuthorityReference)
		return authority.State == controlstate.DNSAuthorityReady, err
	})
	return domain.ID
}

// this tests the real HTTPS publisher path, not the demo's browser copy code.
func TestIntegrationPublisherAliasWildcardPublicTraffic(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx := t.Context()
	f := newServiceRuntimeFixture(t, false, nil)
	const (
		domainName = "hosts.keepalive.example.test"
		canonical  = "prod.live." + domainName
		parent     = "publishers." + canonical
		project    = "wildcard-fixture"
		deployment = "keepalive"
		name       = "production"
	)
	domainID := publisherCustomDomain(t, f, domainName)
	ingress := startSeparatedPrivateIngress(t, f, 0, "wss", nil)
	dial := workloadPublicEndpointDialer(t, ingress.ingresses[0].server, 443)
	transport := &http.Transport{
		TLSClientConfig: f.visitorRoots.Clone(), DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ready, err := f.dns.VerifyAddress(ctx, host, []string{"127.0.0.1"}, nil, nil)
			if err != nil {
				return nil, err
			}
			if !ready {
				return nil, &net.DNSError{Err: "fixture DNS does not send hostname to ingress", Name: host}
			}
			return dial(ctx, network, address)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	visitor := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	mode, protocol := controlv1.Anonymous, controlv1.ServiceProtocolHTTP
	pair, runtime := pairedRuntime(t, f)
	// same saved shape as the Keepalive production-hosts config: an app
	// descriptor, anonymous public HTTPS, and a dedicated child of a custom domain.
	applied, err := f.identity.routes.ApplyProjectConfiguration(ctx, project, controlv1.ApplyProjectConfigurationRequest{
		TeamId: f.identity.teamID, Source: &testProjectSource, Deployment: deployment, Via: &pair.Name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{name: protocol},
		Configuration: controlv1.ProjectConfiguration{
			Settings: &controlv1.DeploymentSettings{DomainId: &domainID},
			Services: map[string]controlv1.ProjectServiceConfiguration{
				name: {Hostname: new(canonical), PublisherAliasParent: new(parent), CertificateScope: new(parent),
					Target: "app", Protocol: &protocol, Public: new(true), Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &mode}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// check both claims before any process registers.
	if applied.AssignmentId == nil || applied.Deployments == nil || len(*applied.Deployments) != 1 || len(applied.Services) != 1 || applied.Services[0].ServiceId == nil {
		t.Fatal("apply did not save the fixture deployment and service")
	}
	deploymentID, serviceID := (*applied.Deployments)[0].Id, *applied.Services[0].ServiceId
	var claims int
	if err := f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.service_namespace_claims
	    WHERE namespace IN ($1,$2) AND domain_id=$3 AND deployment_id=$4
	    AND retired_at IS NULL AND local_source_key='' AND membership_id IS NULL AND owner_team_id IS NULL`,
		parent, canonical, domainID, deploymentID).Scan(&claims); err != nil || claims != 2 {
		t.Fatal("apply did not reserve both the canonical hostname and its dedicated parent", claims, err)
	}
	var queued bool
	if err := f.inspect.QueryRowContext(ctx, `SELECT EXISTS (
	    SELECT 1 FROM control.publisher_alias_wildcards JOIN control.publisher_alias_wildcard_facts
	    USING (parent,team_id,domain_id,domain_revision,ingress_pool_id) WHERE parent=$1 AND service_id=$2)`,
		parent, serviceID).Scan(&queued); err != nil || !queued {
		t.Fatal("apply did not queue a wildcard for the saved service", err)
	}
	privateWait(t, 5*time.Second, func(ctx context.Context) (bool, error) {
		var verified bool
		err := f.inspect.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM control.publisher_alias_wildcards WHERE parent=$1 AND verified_until>now())`, parent).Scan(&verified)
		return verified, err
	})
	origin := runtime.Control.ControlURL()
	team, err := f.identity.authority.GetTeam(ctx, pair.Team)
	if err != nil {
		t.Fatal(err)
	}
	app := &controlv1.IntegrationAppSelection{Team: team.DisplayName, Project: project, Environment: deployment}
	records := wildcardCertificates{runtime.Certificates, origin, *applied.AssignmentId}
	display := map[string]string{}
	register := func() *publisheridentity.Native {
		t.Helper()
		_, key, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		body, err := integrationproof.Registration(origin, runtime.Reference, "", app, key, now)
		if err != nil {
			t.Fatal(err)
		}
		body.Evidence, err = runtime.Evidence(ctx, origin, body, now)
		if err != nil {
			t.Fatal(err)
		}
		lease, err := runtime.Control.RegisterIntegrationPublisher(ctx, body)
		if err != nil || len(lease.Assignments) != 1 || lease.Assignments[0].AssignmentId != *applied.AssignmentId {
			t.Fatal("register wildcard publisher", err)
		}
		display[lease.PublisherIdentityId] = lease.DisplayId
		native, err := publisheridentity.NewAssignedService(runtime.Control, runtime.Authority, key, lease.TeamId, lease.PublisherIdentityId, lease.KeyId, lease.Assignments[0].GrantId, serviceID)
		if err != nil {
			t.Fatal(err)
		}
		saved, err := native.SavedService(ctx)
		if err != nil || saved.Id != serviceID || !saved.PublisherPool {
			t.Fatal("app descriptor did not save a shared publisher service", err)
		}
		return native
	}
	a, b := register(), register()
	if a.PublisherIdentityID() == b.PublisherIdentityID() {
		t.Fatal("expected two distinct publisher identities")
	}
	service, err := a.SavedService(ctx)
	if err != nil || service.Id != serviceID || !service.PublisherPool {
		t.Fatal("app descriptor did not save a shared publisher service", err)
	}
	// emulate an incompatible saved ingress pool without involving DNS. the attempted
	// run, alias and alias claim must all roll back, not fall back to exact DNS.
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := f.inspect.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO control.ingress_pools(id,ipv4_addresses,state,created_at,updated_at)
	    VALUES ('fixture-other-pool',ARRAY['192.0.2.20']::inet[],'enabled',now(),now())`)
	exec(`UPDATE control.service_endpoints SET ingress_pool_id='fixture-other-pool' WHERE hostname=$1`, canonical)
	access, err := a.Access(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.PrepareServiceRun(ctx, service.Id, "incompatible-wildcard", access, publisheridentity.ServiceDeclaration(service))
	var problem *controlclient.ProblemError
	if !errors.As(err, &problem) || problem.Status != http.StatusConflict || !strings.Contains(problem.Problem.Title, "publisher alias parent") {
		t.Fatal("incompatible wildcard did not return an actionable conflict", err)
	}
	var runs, aliases, aliasClaims int
	if err := f.inspect.QueryRowContext(ctx, `SELECT
	    (SELECT count(*) FROM control.service_runs WHERE service_id=$1),
	    (SELECT count(*) FROM control.service_endpoints WHERE service_id=$1 AND service_run_id IS NOT NULL),
	    (SELECT count(*) FROM control.service_namespace_claims WHERE deployment_id=$2 AND namespace LIKE 'p-%.'||$3)`,
		serviceID, deploymentID, parent).Scan(&runs, &aliases, &aliasClaims); err != nil || runs != 0 || aliases != 0 || aliasClaims != 0 {
		t.Fatal("incompatible wildcard left a saved run, alias, or alias claim", runs, aliases, aliasClaims, err)
	}
	exec(`UPDATE control.service_endpoints endpoint SET ingress_pool_id=service.ingress_pool_id
	    FROM control.services service WHERE endpoint.hostname=$1 AND service.id=endpoint.service_id`, canonical)

	_, tcp := f.connectors()
	start := func(native *publisheridentity.Native, body string) (*integrationPublisher, controlv1.ServiceRunPreparation) {
		t.Helper()
		handle := startOwnedIntegrationPublisher(t, f.owner, publisherservice.RunConfig{
			Control: native, Access: native.Access, CertificateStore: records, ServiceID: service.Id,
			PublisherIdentityID: native.PublisherIdentityID(), PublisherGrantID: native.PublisherGrantID(), PublisherKeyID: native.PublisherKeyID(),
			Metadata:       publisheridentity.ServiceMetadata(service),
			Handler:        http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }),
			RelayWebSocket: tcp, WebSocketOnly: true, HeartbeatInterval: 100 * time.Millisecond, DrainTime: time.Second,
		}, nil)
		run := waitForPublisherReady(t, handle)
		if run.RunHostname == nil || *run.RunHostname != display[native.PublisherIdentityID()]+"."+parent {
			t.Fatal("run was not assigned an exact publisher hostname")
		}
		if run.CertificatePlan == nil || !slices.Equal(run.CertificatePlan.Identifiers, []string{"*." + parent, canonical}) || !strings.HasPrefix(run.CertificatePlan.CacheKey, "assignment/"+*applied.AssignmentId+"/") {
			t.Fatal("publisher did not receive the shared canonical and wildcard certificate plan", run.CertificatePlan)
		}
		return handle, run
	}
	visit := func(hostname string, want ...string) {
		t.Helper()
		privateWait(t, 10*time.Second, func(ctx context.Context) (bool, error) {
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hostname, nil)
			if err != nil {
				return false, err
			}
			result, err := visitor.Do(r)
			if err != nil {
				if len(want) == 0 {
					return true, nil
				}
				return false, err
			}
			defer result.Body.Close()
			body, err := io.ReadAll(result.Body)
			return result.StatusCode == http.StatusOK && slices.Contains(want, string(body)), err
		})
	}
	unknown := "p-aaaaaaaaaaaa." + parent
	if resolves, err := f.dns.VerifyAddress(ctx, unknown, []string{"127.0.0.1"}, nil, nil); err != nil || !resolves {
		t.Fatal("unknown alias did not resolve by wildcard", err)
	}
	first, firstRun := start(a, "first workload")
	alias := *firstRun.RunHostname
	visit(canonical, "first workload")
	visit(alias, "first workload")
	visit(unknown)
	checkWildcardRefresh(t, f, parent, alias, visit)
	for _, fence := range []string{"shadow", "wrong ingress address", "expired proof"} {
		var change string
		switch fence {
		case "shadow":
			change = `UPDATE control.publisher_alias_wildcards SET shadowed_labels=ARRAY[split_part($2,'.',1)] WHERE parent=$1`
		case "wrong ingress address":
			change = `UPDATE control.publisher_alias_wildcards SET ipv4_addresses=ARRAY['192.0.2.200']::inet[] WHERE parent=$1 AND $2<>''`
		case "expired proof":
			change = `UPDATE control.publisher_alias_wildcards SET verified_until=now()-interval '1 second' WHERE parent=$1 AND $2<>''`
		}
		if _, err := f.inspect.ExecContext(ctx, change, parent, alias); err != nil {
			t.Fatal(fence, err)
		}
		visit(alias)
		visit(canonical, "first workload")
		// the real DNS worker must observe the current provider/authority
		// facts again before an alias can be routed after proof withdrawal.
		if _, err := f.inspect.ExecContext(ctx, `UPDATE control.publisher_alias_wildcards SET available_at=now() WHERE parent=$1`, parent); err != nil {
			t.Fatal(err)
		}
		visit(alias, "first workload")
	}
	second, secondRun := start(b, "second workload")
	secondAlias := *secondRun.RunHostname
	if secondAlias == alias || secondRun.RunNumber <= firstRun.RunNumber {
		t.Fatal("a different ready identity did not get its own alias and run")
	}
	visit(alias, "first workload")
	visit(secondAlias, "second workload")
	visit(canonical, "first workload", "second workload")
	// the SDK uses the canonical hostname even when it requests one process.
	// stop that process while its sibling is still serving the same hostname.
	sdk := registeredConnector(t, f, project, deployment, deploymentID, name)
	pinned := func(publisher, want string) {
		t.Helper()
		connection, err := sdk.ConnectPublisher(ctx, ctx, name, publisher, connectorstream.Config{
			RelayWebSocket: tcp, WebSocketOnly: true, ServiceTLS: f.visitorRoots.Clone(),
		})
		if err != nil {
			t.Fatal("connect to selected publisher", err)
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Error(err)
			}
		}()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+canonical+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := connection.Fetch(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 128))
		if err = errors.Join(err, response.Body.Close()); err != nil || response.StatusCode != http.StatusOK || string(body) != want {
			t.Fatalf("pin %s: got %d %q, want %q: %v", publisher, response.StatusCode, body, want, err)
		}
	}
	firstID, secondID := display[a.PublisherIdentityID()], display[b.PublisherIdentityID()]
	pinned(firstID, "first workload")
	pinned(secondID, "second workload")
	stopIntegrationPublisher(t, first)
	visit(alias)
	visit(secondAlias, "second workload")
	visit(canonical, "second workload")
	if run, err := sdk.SelectRun(ctx, name, firstID); err == nil || run.ServiceRunId != "" {
		t.Fatal("stopped publisher selected its ready sibling")
	}
	pinned(secondID, "second workload")

	returning, returningRun := start(a, "returning workload")
	if *returningRun.RunHostname != alias || returningRun.RunNumber <= secondRun.RunNumber {
		t.Fatal("returning identity did not retain its hostname on a newer run")
	}
	visit(alias, "returning workload")
	pinned(firstID, "returning workload")
	visit(secondAlias, "second workload")
	var orders int
	if err := f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.acme_orders WHERE service_id=$1`, serviceID).Scan(&orders); err != nil || orders != 1 {
		t.Fatal("publisher addresses did not reuse one certificate", orders, err)
	}
	stopIntegrationPublisher(t, returning)
	stopIntegrationPublisher(t, second)
	visit(alias)
	visit(secondAlias)
	f.dns.mu.Lock()
	exactA, exactB, shared := f.dns.exactWrites[alias+"."], f.dns.exactWrites[secondAlias+"."], f.dns.exactWrites[canonical+"."]
	f.dns.mu.Unlock()
	if exactA != 0 || exactB != 0 || shared == 0 {
		t.Fatalf("DNS writes: %d and %d at publisher aliases, %d at canonical hostname", exactA, exactB, shared)
	}
	// a second service cannot claim an address inside the publisher subtree.
	const sibling = "spare." + parent
	siblingConfig := applied.Configuration.Services[name]
	siblingConfig.Hostname = new(sibling)
	siblingConfig.PublisherAliasParent, siblingConfig.CertificateScope = nil, nil
	siblingConfig.Name = new("spare")
	applied.Configuration.Services["spare"] = siblingConfig
	applied.ServiceDeclarations["spare"] = protocol
	if _, err := f.identity.routes.ApplyProjectConfiguration(ctx, project, controlv1.ApplyProjectConfigurationRequest{
		TeamId: f.identity.teamID, Source: &testProjectSource, Deployment: deployment, ExpectedRevision: applied.Revision, Via: &pair.Name,
		ServiceDeclarations: applied.ServiceDeclarations, Configuration: applied.Configuration,
	}); err == nil {
		t.Fatal("a sibling shared the first service's publisher subtree")
	}
	siblingConfig.Hostname = new("spare." + domainName)
	siblingConfig.PublisherAliasParent = new("publishers." + *siblingConfig.Hostname)
	siblingConfig.CertificateScope = siblingConfig.PublisherAliasParent
	applied.Configuration.Services["spare"] = siblingConfig
	if _, err := f.identity.routes.ApplyProjectConfiguration(ctx, project, controlv1.ApplyProjectConfigurationRequest{
		TeamId: f.identity.teamID, Source: &testProjectSource, Deployment: deployment, ExpectedRevision: applied.Revision, Via: &pair.Name,
		ServiceDeclarations: applied.ServiceDeclarations, Configuration: applied.Configuration,
	}); err != nil {
		t.Fatal(err)
	}
	// simulate a conflicting stored claim, including a different ingress pool.
	exec(`UPDATE control.services SET certificate_scope=$1,run_alias_parent=$1 WHERE certificate_hostname=$2`, parent, *siblingConfig.Hostname)
	var compatibleServices int
	countFacts := func(want int) {
		t.Helper()
		if err := f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.publisher_alias_wildcard_facts WHERE parent=$1`, parent).
			Scan(&compatibleServices); err != nil || compatibleServices != want {
			t.Fatal("unexpected compatible wildcard services", compatibleServices, err)
		}
	}
	countFacts(2)
	exec(`WITH moved AS (
	    UPDATE control.services SET ingress_pool_id='fixture-other-pool' WHERE certificate_hostname=$1 RETURNING id
	) UPDATE control.service_endpoints SET ingress_pool_id='fixture-other-pool' FROM moved
	    WHERE service_id=moved.id AND hostname=$1`, *siblingConfig.Hostname)
	countFacts(0)
	_, err = a.PrepareServiceRun(ctx, service.Id, "conflicting-wildcard", access, publisheridentity.ServiceDeclaration(service))
	if !errors.As(err, &problem) || problem.Status != http.StatusConflict || !strings.Contains(problem.Problem.Title, "publisher alias parent") {
		t.Fatal("conflicting ingress pools did not return an actionable conflict", err)
	}
	if _, err := f.inspect.ExecContext(ctx, `UPDATE control.services SET enabled=false WHERE id=$1`, service.Id); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE control.services SET enabled=false WHERE certificate_hostname=$1`, *siblingConfig.Hostname)
	if _, err := f.inspect.ExecContext(ctx, `UPDATE control.publisher_alias_wildcards SET available_at=now() WHERE parent=$1`, parent); err != nil {
		t.Fatal(err)
	}
	privateWait(t, 5*time.Second, func(ctx context.Context) (bool, error) {
		resolves, err := f.dns.VerifyAddress(ctx, unknown, []string{"127.0.0.1"}, nil, nil)
		if err != nil || resolves {
			return false, err
		}
		var retired bool
		err = f.inspect.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM control.publisher_alias_wildcards WHERE parent=$1)`, parent).Scan(&retired)
		return retired, err
	})
}

func checkWildcardRefresh(t *testing.T, f *privateSeparatedFixture, parent, alias string, visit func(string, ...string)) {
	t.Helper()
	ctx := t.Context()
	var deadline time.Time
	if err := f.inspect.QueryRowContext(ctx, `UPDATE control.publisher_alias_wildcards
	    SET shadowed_labels=ARRAY['p-old-shadow'] WHERE parent=$1 RETURNING verified_until`, parent).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	inconclusive := errors.New("fixture Route 53 transport unavailable")
	refresh := func(result controldns.PublisherAliasWildcardRecords, failure error, wantErrors int) {
		t.Helper()
		f.dns.mu.Lock()
		f.dns.wildcardResult, f.dns.wildcardError = result, failure
		f.dns.mu.Unlock()
		if _, err := f.inspect.ExecContext(ctx, `UPDATE control.publisher_alias_wildcards SET available_at=now() WHERE parent=$1`, parent); err != nil {
			t.Fatal(err)
		}
		privateWait(t, 5*time.Second, func(ctx context.Context) (bool, error) {
			var count int
			err := f.inspect.QueryRowContext(ctx, `SELECT consecutive_errors FROM control.publisher_alias_wildcards WHERE parent=$1`, parent).Scan(&count)
			return count == wantErrors, err
		})
	}
	refresh(controldns.PublisherAliasWildcardRecords{}, inconclusive, 1)
	visit(alias, "first workload")
	var retained, expired bool
	if err := f.inspect.QueryRowContext(ctx, `SELECT
	    control.publisher_alias_dns_until(e,$2::timestamptz - interval '1 microsecond')=$2,
	    control.publisher_alias_dns_until(e,$2) IS NULL
	    FROM control.service_endpoints e WHERE e.hostname=$1`,
		alias, deadline).Scan(&retained, &expired); err != nil || !retained || !expired {
		t.Fatal("inconclusive refresh changed the original proof deadline", retained, expired, err)
	}
	label, _, _ := strings.Cut(alias, ".")
	refresh(controldns.PublisherAliasWildcardRecords{ShadowedLabels: []string{label}}, inconclusive, 2)
	var bothShadows bool
	if err := f.inspect.QueryRowContext(ctx, `SELECT verified_until=$2,
	    shadowed_labels @> ARRAY['p-old-shadow',$3]
	    FROM control.publisher_alias_wildcards WHERE parent=$1`,
		parent, deadline, label).Scan(&retained, &bothShadows); err != nil || !retained || !bothShadows {
		t.Fatal("inconclusive refresh extended proof or lost its shadow labels", retained, bothShadows, err)
	}
	visit(alias)
	refresh(controldns.PublisherAliasWildcardRecords{Invalid: true}, inconclusive, 3)
	var withdrawn bool
	if err := f.inspect.QueryRowContext(ctx, `SELECT verified_until IS NULL FROM control.publisher_alias_wildcards WHERE parent=$1`, parent).
		Scan(&withdrawn); err != nil || !withdrawn {
		t.Fatal("a failed repair did not withdraw known invalid proof", err)
	}
	refresh(controldns.PublisherAliasWildcardRecords{}, nil, 0)
	visit(alias, "first workload")

	// a transport failure must not preserve proof across an address change.
	changePoolAddress := func(ip string) {
		t.Helper()
		if _, err := f.inspect.ExecContext(ctx, `UPDATE control.ingress_pools SET ipv4_addresses=ARRAY[$2::inet] WHERE id=$1`,
			controlstate.PrimaryIngressPoolID, ip); err != nil {
			t.Fatal(err)
		}
	}
	changePoolAddress("127.0.0.2")
	refresh(controldns.PublisherAliasWildcardRecords{}, inconclusive, 1)
	changePoolAddress("127.0.0.1")
	if err := f.inspect.QueryRowContext(ctx, `SELECT verified_until IS NULL FROM control.publisher_alias_wildcards WHERE parent=$1`, parent).
		Scan(&withdrawn); err != nil || !withdrawn {
		t.Fatal("a failed refresh retained proof for an obsolete ingress address", err)
	}
	visit(alias)
	refresh(controldns.PublisherAliasWildcardRecords{}, nil, 0)
	visit(alias, "first workload")
}
