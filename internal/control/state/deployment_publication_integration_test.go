package state

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type publicationHost struct {
	installation VerifiedInstallation
	integration  Integration
}

func pairPublicationHost(t *testing.T, d *Database, r *ApplyProjectConfigurationRequest) publicationHost {
	t.Helper()
	p := VerifiedInstallation{IntegrationSpec: IntegrationSpec{Provider: "host", Compute: "host", Name: "office"},
		TeamID: r.TeamID, ResourceID: "host:" + r.TeamID, RuntimeIdentity: "sha256:" + r.TeamID, VerifiedAt: r.Now, ApproveBefore: r.Now.Add(time.Hour)}
	r.Via = p.Name
	return publicationHost{p, approveTestInstallation(t, d, *r, p)}
}

func (h publicationHost) access(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, apps bool) PublisherAccess {
	t.Helper()
	process := h.register(t, d, r, apps)
	access := publisherAccess(t, d, process.PublisherIdentity, process.private, "", r.Now)
	if access.Until.After(*process.ExpiresAt) {
		t.Fatal("access outlived provider proof")
	}
	return access
}

type publicationProcess struct {
	PublisherIdentity
	display string
	private publisherproof.PrivateKey
}

func (h publicationHost) assigned(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, apps bool) (PublisherAccess, AssignedEnvironment) {
	t.Helper()
	access := h.access(t, d, r, apps)
	env, err := d.AssignedEnvironment(t.Context(), access.Token, r.Now)
	if err != nil || env.Project != r.ProjectKey || env.Name != r.Deployment {
		t.Fatal("read assigned environment", env.Project, env.Name, err)
	}
	return access, env
}

func (h publicationHost) register(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, apps bool) publicationProcess {
	t.Helper()
	proof, key := testPublisherProof(t, h.installation, h.integration.ID, mustOpaqueID(t, opaqueid.RequestPrefix), r.Now)
	if apps {
		team, err := d.GetTeam(t.Context(), r.ActorID, r.TeamID)
		if err != nil {
			t.Fatal(err)
		}
		proof.App = &controlv1.IntegrationAppSelection{Team: team.DisplayName, Project: r.ProjectKey, Environment: r.Deployment}
	}
	p, err := d.RegisterIntegrationPublisher(t.Context(), proof, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Assignments {
		if a.Project == r.ProjectKey && a.Name == r.Deployment {
			return publicationProcess{PublisherIdentity{ID: p.ID, KeyID: p.KeyID, GrantID: a.GrantID, ExpiresAt: &p.ExpiresAt}, p.DisplayID, key}
		}
	}
	t.Fatal("no assignment for", r.ProjectKey, r.Deployment)
	return publicationProcess{}
}

type deploymentPublicationFixture struct {
	d                   *Database
	now                 time.Time
	project             ApplyProjectConfigurationRequest
	production, staging Deployment
	host                publicationHost
}

func newDeploymentPublicationFixture(t *testing.T) deploymentPublicationFixture {
	t.Helper()
	return publicationEnvironments(t, true)
}

func publicationEnvironments(t *testing.T, assigned bool) deploymentPublicationFixture {
	t.Helper()
	d, now := newControlStateIntegrationDatabase(t, "deployment_publication")
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"web": {Target: "app", Public: new(true), HTTP: &config.HTTPService{Access: &config.Access{Mode: "anonymous"}}},
		"api": {Target: "app", Public: new(true)},
		"db":  {Protocol: "postgres", Target: "database.internal:5432"},
	}}
	r = selectedProjectRequest(r, "production")
	var host publicationHost
	if assigned {
		host = pairPublicationHost(t, d, &r)
	}
	first, err := d.ApplyProjectConfiguration(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	scope := DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}
	production, err := d.GetDeployment(t.Context(), scope, "production")
	if err != nil {
		t.Fatal(err)
	}
	stage := r
	stage.ExpectedRevision, stage.Deployment = first.Revision, "staging"
	stage.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"web": {Target: "app", Public: new(true)},
	}}
	if _, err = d.ApplyProjectConfiguration(t.Context(), stage); err != nil {
		t.Fatal(err)
	}
	staging, err := d.GetDeployment(t.Context(), scope, "staging")
	if err != nil {
		t.Fatal(err)
	}
	return deploymentPublicationFixture{d, now, r, production, staging, host}
}

func (f deploymentPublicationFixture) namespace(t *testing.T) PublisherAccess {
	t.Helper()
	service, err := f.d.GetService(t.Context(), f.production.Services["web"].ID, f.project.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	actor := serviceTestAuthority{TeamID: f.project.TeamID, ActingIdentityID: f.project.ActorID, DomainID: service.DomainID}
	enrollment := publisherEnrollment(t, f.d, actor, PublisherScope{Kind: "namespace", TeamID: actor.TeamID, DomainID: actor.DomainID}, f.now)
	public, key, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return publisherAccess(t, f.d, p, key, "", f.now)
}

func assertDeploymentServiceHTTPMode(t *testing.T, d *Database, id string, expected VisitorAccessMode) {
	t.Helper()
	settings, err := d.serviceHTTPSettings(t.Context(), controlstatedb.New(d.pool), id)
	if err != nil {
		t.Fatal(err)
	}
	mode := VisitorAccessRestricted
	if settings != nil && settings.Access != nil {
		mode = VisitorAccessMode(settings.Access.VisitorMode())
	}
	if mode != expected {
		t.Fatalf("service HTTP access: got %q, want %q", mode, expected)
	}
}

type deploymentServiceRunFixture struct {
	service  ServiceRecord
	prepared ServiceRunPreparation
	run      ServiceRunState
}

func startDeploymentServiceRun(t *testing.T, f deploymentPublicationFixture, access PublisherAccess, id, attempt string) deploymentServiceRunFixture {
	t.Helper()
	service, err := f.d.GetServiceForPublisher(t.Context(), id, access.PublisherIdentity, f.now)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := f.d.PrepareServiceRun(t.Context(), service.ID, access.PublisherIdentity, attempt, f.now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	run, err := f.d.StartServiceRun(t.Context(), service.ID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.PublisherGrantID != access.GrantID || prepared.PublisherIdentityID != access.ID || prepared.PublisherKeyID != access.KeyID {
		t.Fatal("service run substituted the registered grant, identity, or signing key")
	}
	return deploymentServiceRunFixture{service, prepared, run}
}

func readyDeploymentServiceRun(t *testing.T, d *Database, fixture deploymentServiceRunFixture, leases map[string]RelayLease, now time.Time) {
	t.Helper()
	installPrivateTestCertificate(t, d, fixture.prepared, fixture.run, now)
	for _, slot := range fixture.run.Connections {
		lease := leases[slot.RelayServiceID].RelayLeaseIdentity
		if _, err := d.ClaimServicePublisherConnection(t.Context(), slot.PublisherConnectionID, fixture.run.ServiceID, fixture.run.RunID, fixture.run.RunNumber, slot.Revision, slot.Credential, netip.MustParseAddr("127.0.0.1"), lease, now); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReadyServicePublisherConnection(t.Context(), slot.PublisherConnectionID, fixture.run.RunID, fixture.run.RunNumber, slot.Revision, lease, now); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := d.HeartbeatServiceRun(t.Context(), fixture.run.ServiceID, fixture.run.RunID, fixture.run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil || state.State != "ready" {
		t.Fatal("service run did not become ready with its certificate and relay connections", err)
	}
}

func (f deploymentPublicationFixture) approve(t *testing.T, names map[string][]string) (RegisterDeploymentCredentialRequest, DeploymentCredential, PublisherAccess) {
	t.Helper()
	r, key := managementRegistration(t, DeploymentScope{TeamID: f.project.TeamID, ProjectKey: f.project.ProjectKey, ActorID: f.project.ActorID}, f.now)
	var err error
	r.IdempotencyKey, err = opaqueid.New(opaqueid.RequestPrefix)
	if err != nil {
		t.Fatal(err)
	}
	r.Permissions = names
	r.AllDeployments, r.DeploymentIDs = false, []string{f.production.ID}
	credential, err := f.d.RegisterDeploymentCredential(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	return r, credential, managementAccess(t, f.d, credential, key, f.now)
}

func (f deploymentPublicationFixture) scope(access PublisherAccess) DeploymentScope {
	return DeploymentScope{TeamID: f.project.TeamID, ProjectKey: f.project.ProjectKey, AccessToken: access.Token}
}

func temporaryRequest(t *testing.T) AllocateServiceRequest {
	t.Helper()
	return AllocateServiceRequest{Invocation: mustOpaqueID(t, opaqueid.InvocationPrefix), Configuration: ProjectServiceConfiguration{Target: "http://127.0.0.1:3000"}}
}

func TestIntegrationDeploymentPublicationIndependentApproval(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	ctx := t.Context()
	web := f.production.Services["web"].ID
	for _, capability := range []string{"manage", "connect"} {
		t.Run(capability, func(t *testing.T) {
			r, credential, access := f.approve(t, map[string][]string{capability: {"web"}})
			recovered, err := f.d.RegisterDeploymentCredential(t.Context(), r)
			if err != nil || !reflect.DeepEqual(credential, recovered) {
				t.Fatal("registration recovery changed independent approval", err)
			}
			if service, err := f.d.GetServiceForPublisher(ctx, web, access.PublisherIdentity, f.now); !errors.Is(err, ErrServiceAccess) || service.ID != "" {
				t.Fatal("registered key could publish", err)
			}
			if _, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, temporaryRequest(t), f.now); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("registered key could allocate", err)
			}
			r.Permissions["publish"] = []string{"web"}
			if _, err := f.d.RegisterDeploymentCredential(ctx, r); !errors.Is(err, ErrProjectConfigurationInvalid) {
				t.Fatal("registration retry expanded approval", err)
			}
		})
	}
	access := f.host.access(t, f.d, f.project, true)
	service, err := f.d.GetServiceForPublisher(ctx, web, access.PublisherIdentity, f.now)
	if err != nil || service.ID != web {
		t.Fatal("assigned app lost saved policy", err)
	}
	assertDeploymentServiceHTTPMode(t, f.d, web, VisitorAccessAnonymous)
	if _, err := f.d.GetDeployment(ctx, f.scope(access), "production"); !errors.Is(err, ErrDeploymentAccess) {
		t.Fatal("publish implied management", err)
	}
	if err := f.d.PrepareVisitorSigningKeys(ctx, testVisitorIssuer, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.IssueVisitorToken(ctx, testVisitorIssuer, visitorscope.Scope{Kind: visitorscope.Service, ID: f.production.Services["db"].ID}, RegisteredKeyTokenSource{Credential: access.Token}, f.now); err == nil {
		t.Fatal("publish implied connection")
	}
	for _, id := range []string{f.staging.Services["web"].ID, f.production.Services["db"].ID} {
		if result, err := f.d.GetServiceForPublisher(ctx, id, access.PublisherIdentity, f.now); err == nil || result.ID != "" {
			t.Fatal("publication escaped assignment")
		}
	}
	if _, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, temporaryRequest(t), f.now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("named publication implied allocation", err)
	}
	r, _ := managementRegistration(t, DeploymentScope{TeamID: f.project.TeamID, ProjectKey: f.project.ProjectKey, ActorID: f.project.ActorID}, f.now)
	r.Permissions = map[string][]string{"publish": {"db"}}
	if _, err := f.d.RegisterDeploymentCredential(t.Context(), r); !errors.Is(err, ErrProjectConfigurationInvalid) {
		t.Fatal("publication approved a database protocol", err)
	}
}

func TestIntegrationDeploymentPublicationRetiredApprovals(t *testing.T) {
	// unassigned environments exercise the previous credential fallback.
	f := publicationEnvironments(t, false)
	ctx := t.Context()
	for _, kind := range []string{"named", "temporary"} {
		t.Run(kind, func(t *testing.T) {
			r, credential, access := f.approve(t, map[string][]string{"connect": {"web"}})
			var err error
			if kind == "named" {
				_, err = f.d.pool.Exec(ctx, `INSERT INTO control.deployment_management_services(grant_id,team_id,project_key,capability,service,protocol)
					VALUES($1,$2,$3,'publish','web','http')`, credential.GrantID, r.TeamID, r.ProjectKey)
			} else {
				_, err = f.d.pool.Exec(ctx, `UPDATE control.deployment_management_grants SET temporary_publication='restricted' WHERE grant_id=$1`, credential.GrantID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.d.AuthenticatePublisherAccess(ctx, access.Token, "", f.now); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("accepted a stale publication approval", err)
			}
			web := f.production.Services["web"].ID
			if _, err := f.d.GetServiceForPublisher(ctx, web, access.PublisherIdentity, f.now); !errors.Is(err, ErrServiceAccess) {
				t.Fatal("previously authenticated key published a saved service", err)
			}
			if _, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, temporaryRequest(t), f.now); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("previously authenticated key allocated a service", err)
			}
		})
	}
}

func TestIntegrationDeploymentPublicationTemporaryRecoveryAndCleanup(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	ctx := t.Context()
	access := f.namespace(t)
	request := temporaryRequest(t)
	first, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, request, f.now)
	if err != nil {
		t.Fatal(err)
	}
	label, namespace, found := strings.Cut(first.Endpoint.Hostname, ".")
	if !found || !regexp.MustCompile(`^s-[a-z2-7]{26}$`).MatchString(label) || namespace != access.Scope.Namespace {
		t.Fatalf("temporary service hostname %q is not a generated service name in %q", first.Endpoint.Hostname, access.Scope.Namespace)
	}
	if !first.Ephemeral || !first.Endpoint.Public || first.Endpoint.Port != 443 {
		t.Fatal("temporary service lost its ephemeral public HTTPS endpoint")
	}
	assertDeploymentServiceHTTPMode(t, f.d, first.ID, VisitorAccessRestricted)
	var ports, grants int
	if err := f.d.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM control.service_port_claims WHERE service_id=$1),(SELECT count(*) FROM control.publisher_grants WHERE publisher_identity_id=$2)`, first.ID, access.ID).Scan(&ports, &grants); err != nil || ports != 0 || grants != 1 {
		t.Fatal("temporary service reserved an HTTP port or created a child grant", ports, grants, err)
	}
	recovered, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, request, f.now)
	if err != nil || !reflect.DeepEqual(first, recovered) {
		t.Fatal("lost allocation reply changed original URL/deadline", err)
	}
	changed := request
	changed.Configuration.Target = "http://127.0.0.1:4000"
	if _, err = f.d.AllocatePublisherService(ctx, access.PublisherIdentity, changed, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("retry changed its target", err)
	}
	anonymous := request
	anonymous.Configuration.HTTP = &config.HTTPService{Access: &config.Access{Mode: "anonymous"}}
	if _, err = f.d.AllocatePublisherService(ctx, access.PublisherIdentity, anonymous, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("restricted allocation became anonymous on retry", err)
	}
	other := f.namespace(t)
	if _, err := f.d.GetServiceForPublisher(ctx, first.ID, other.PublisherIdentity, f.now); err == nil {
		t.Fatal("another credential adopted the allocation", err)
	}
	if err := f.d.DeletePublisherService(ctx, other.PublisherIdentity, first.ID, f.now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("another credential deleted the allocated service", err)
	}
	if err := f.d.DeletePublisherService(ctx, access.PublisherIdentity, f.production.Services["web"].ID, f.now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("temporary approval deleted a named service", err)
	}
	if err := f.d.DeletePublisherService(ctx, access.PublisherIdentity, first.ID, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err = f.d.AllocatePublisherService(ctx, access.PublisherIdentity, request, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("retry resurrected a deleted allocation", err)
	}
	fresh, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, temporaryRequest(t), f.now)
	if err != nil || fresh.ID == first.ID || fresh.Endpoint.Hostname == first.Endpoint.Hostname {
		t.Fatal("fresh invocation reused an allocation", err)
	}
	scope := DeploymentScope{TeamID: f.project.TeamID, ActorID: f.project.ActorID, ProjectKey: f.project.ProjectKey}
	if err = f.d.DeleteDeployment(ctx, scope, f.production.ID, f.production.Revision, f.now); err != nil {
		t.Fatal(err)
	}
	u, err := controlstatedb.New(f.d.pool).LockService(ctx, fresh.ID)
	if err != nil || u.DeletedAt.Valid {
		t.Fatal("deployment deletion retired an independent temporary service", err)
	}
	if _, err := controlstatedb.New(f.d.pool).GetPublisherAllocation(ctx, fresh.ID); err != nil {
		t.Fatal("deployment deletion discarded the allocation tombstone", err)
	}
	if _, err = f.d.AllocatePublisherService(ctx, access.PublisherIdentity, temporaryRequest(t), f.now); err != nil {
		t.Fatal("deployment deletion revoked namespace authority", err)
	}
}

func TestIntegrationDeploymentPublicationSignedRunAndRevocation(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	_, _, _, _ = publishRunPrerequisitesInDatabase(t, f.d, f.now, nil)
	app, temporary := f.host.access(t, f.d, f.project, true), f.namespace(t)
	until := f.now.Add(10 * time.Second)
	if _, err := f.d.pool.Exec(t.Context(), `UPDATE control.publisher_grants SET expires_at=$3 WHERE id IN ($1,$2)`, app.GrantID, temporary.GrantID, until); err != nil {
		t.Fatal(err)
	}
	t.Run("named-service", func(t *testing.T) {
		access := app
		service, err := f.d.GetServiceForPublisher(t.Context(), f.production.Services["web"].ID, access.PublisherIdentity, f.now)
		if err != nil {
			t.Fatal(err)
		}
		request := ServiceRunRequest{Metadata: service.ServiceMetadata}
		prepared, err := f.d.PrepareServiceRun(t.Context(), service.ID, access.PublisherIdentity, "signed-deployment-service", f.now, request)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := f.d.PrepareServiceRun(t.Context(), service.ID, access.PublisherIdentity, "signed-deployment-service", f.now, request)
		if err != nil || !reflect.DeepEqual(prepared, recovered) || prepared.PublisherGrantID != access.GrantID || prepared.PublisherKeyID != access.KeyID {
			t.Fatal("signed service preparation recovery changed authority", err)
		}
		run, err := f.d.StartServiceRun(t.Context(), service.ID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, f.now)
		if err != nil || !run.ExpiresAt.Equal(until) || !prepared.ExpiresAt.Equal(until) {
			t.Fatal("service run outlived approval", err)
		}
		heartbeat, err := f.d.HeartbeatServiceRun(t.Context(), service.ID, run.RunID, run.Token, f.now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
		if err != nil || !heartbeat.ExpiresAt.Equal(until) {
			t.Fatal("service renewal extended the fixed grant deadline", err)
		}
		var grants int
		if err := f.d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.publisher_grants WHERE publisher_identity_id=$1`, access.ID).Scan(&grants); err != nil || grants != 1 {
			t.Fatal("named publication created a child grant", grants, err)
		}
	})
	t.Run("temporary-allocation", func(t *testing.T) {
		access := temporary
		r := temporaryRequest(t)
		r.Configuration.HTTP = &config.HTTPService{Access: &config.Access{Mode: "anonymous"}}
		service, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, r, f.now)
		if err != nil {
			t.Fatal(err)
		}
		request := ServiceRunRequest{Metadata: service.ServiceMetadata}
		prepared, err := f.d.PrepareServiceRun(t.Context(), service.ID, access.PublisherIdentity, "signed-temporary-service", f.now, request)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := f.d.PrepareServiceRun(t.Context(), service.ID, access.PublisherIdentity, "signed-temporary-service", f.now, request)
		if err != nil || !reflect.DeepEqual(prepared, recovered) || prepared.PublisherGrantID != access.GrantID || prepared.PublisherKeyID != access.KeyID {
			t.Fatal("signed run recovery changed authority", err)
		}
		run, err := f.d.StartServiceRun(t.Context(), service.ID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, f.now)
		if err != nil || !run.ExpiresAt.Equal(until) || service.ExpiresAt == nil || !service.ExpiresAt.Equal(until) {
			t.Fatal("run outlived approval")
		}
		heartbeat, err := f.d.HeartbeatServiceRun(t.Context(), service.ID, run.RunID, run.Token, f.now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
		if err != nil || !heartbeat.ExpiresAt.Equal(until) {
			t.Fatal("renewal extended the fixed grant deadline", err)
		}
	})
	for _, id := range []string{app.ID, temporary.ID} {
		if err := f.d.RevokePublisherIdentity(t.Context(), f.project.TeamID, id, f.project.ActorID, f.now); err != nil {
			t.Fatal(err)
		}
	}
	var open int
	if err := f.d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.service_runs WHERE publisher_identity_id IN ($1,$2) AND closed_at IS NULL`, app.ID, temporary.ID).Scan(&open); err != nil || open != 0 {
		t.Fatal("revocation retained active publication", err)
	}
}

func TestIntegrationDeploymentPublicationRetirementAndCrashExpiry(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	r, _, registered := f.approve(t, map[string][]string{"connect": {"web"}})
	app := f.host.access(t, f.d, f.project, true)
	access := f.namespace(t)
	request := temporaryRequest(t)
	u, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.d.pool.Exec(t.Context(), `UPDATE control.domains SET state='releasing' WHERE id=$1`, u.DomainID); err != nil {
		t.Fatal(err)
	}
	if result, err := f.d.GetServiceForPublisher(t.Context(), f.production.Services["web"].ID, app.PublisherIdentity, f.now); !errors.Is(err, ErrServiceAccess) || result.ID != "" {
		t.Fatal("publication retained a releasing domain", err)
	}
	if _, err = f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now); err == nil {
		t.Fatal("allocation recovery retained a releasing domain")
	}
	if _, err = f.d.pool.Exec(t.Context(), `UPDATE control.domains SET state='ready' WHERE id=$1`, u.DomainID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.d.ExpireServiceRuns(t.Context(), f.now.Add(ephemeralServiceGracePeriod+time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("crash expiry resurrected an allocation", err)
	}
	for _, protocol := range []string{"tcp", "http"} {
		if _, err = f.d.pool.Exec(t.Context(), `UPDATE control.project_services SET protocol=$3 WHERE team_id=$1 AND project_key=$2 AND name='web'`, r.TeamID, r.ProjectKey, protocol); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = f.d.AuthenticatePublisherAccess(t.Context(), registered.Token, "", f.now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("protocol rollback restored registered approval", err)
	}
	if _, err = f.d.RegisterDeploymentCredential(t.Context(), r); !errors.Is(err, ErrDeploymentCredentialUnavailable) {
		t.Fatal("registration replay restored retired approval", err)
	}
}

func TestIntegrationDeploymentPublicationAuthorityAfterLockWait(t *testing.T) {
	for _, operation := range []string{"named", "allocate", "recover"} {
		for _, boundary := range []string{"identity", "grant", "key", "deadline"} {
			t.Run(operation+"/"+boundary, func(t *testing.T) {
				f := newDeploymentPublicationFixture(t)
				var access PublisherAccess
				if operation == "named" {
					access = f.host.access(t, f.d, f.project, true)
				} else {
					access = f.namespace(t)
				}
				request := temporaryRequest(t)
				if operation == "recover" {
					if _, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				workers := newIntegrationWorkers(t, cancel)
				defer workers.stop()
				gate, err := f.d.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackTestTransaction(t, gate)
				if _, err = controlstatedb.New(gate).LockLocalTeamForMutation(ctx, f.project.TeamID); err != nil {
					t.Fatal(err)
				}
				if boundary == "deadline" {
					if _, err = gate.Exec(ctx, `UPDATE control.publisher_grants SET expires_at=$2 WHERE id=$1`, access.GrantID, f.now.Add(150*time.Millisecond)); err != nil {
						t.Fatal(err)
					}
				}
				done := make(chan error, 1)
				started := time.Now()
				workers.Go(func() {
					if operation == "named" {
						result, err := f.d.GetServiceForPublisher(ctx, f.production.Services["web"].ID, access.PublisherIdentity, f.now)
						if err != nil && result.ID != "" {
							err = errors.Join(err, errors.New("denied read returned service"))
						}
						done <- err
						return
					}
					result, err := f.d.AllocatePublisherService(ctx, access.PublisherIdentity, request, f.now)
					if err != nil && result.ID != "" {
						err = errors.Join(err, errors.New("denied allocation returned URL"))
					}
					done <- err
				})
				waitForPostgresBlock(t, ctx, f.d, int32(gate.Conn().PgConn().PID()), done)
				switch boundary {
				case "identity":
					_, err = gate.Exec(ctx, `UPDATE control.publisher_identities SET revoked_at=$2 WHERE id=$1`, access.ID, f.now)
				case "grant":
					_, err = gate.Exec(ctx, `UPDATE control.publisher_grants SET revoked_at=$2 WHERE id=$1`, access.GrantID, f.now)
				case "key":
					_, err = gate.Exec(ctx, `UPDATE control.publisher_identity_keys SET retired_at=$2 WHERE id=$1`, access.KeyID, f.now)
				case "deadline":
					timer := time.NewTimer(max(0, time.Until(started.Add(250*time.Millisecond))))
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						t.Fatal(context.Cause(ctx))
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if err = gate.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				want := ErrPublisherIdentity
				if operation == "named" {
					want = ErrServiceAccess
				}
				if err = awaitIntegrationResult(t, ctx, done); !errors.Is(err, want) {
					t.Fatal("waiting publication escaped current authority", err)
				}
			})
		}
	}
}
