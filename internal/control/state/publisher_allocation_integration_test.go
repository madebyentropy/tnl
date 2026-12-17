package state

import (
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherAllocationSimpleTeamName(t *testing.T) {
	d, now, owner, team := newAuthorityTeam(t)
	d.managedURLMode = naming.ManagedURLModeSimple
	ctx := t.Context()
	members, err := d.ListTeamMemberships(ctx, owner, team.ID)
	if err != nil || len(members) != 1 {
		t.Fatal("missing owner", err)
	}
	domain, err := controlstatedb.New(d.pool).FindManagedDomain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actor := serviceTestAuthority{TeamID: team.ID, ActingIdentityID: owner, DomainID: domain.ID}
	enrollment := publisherEnrollment(t, d, actor, PublisherScope{TeamID: team.ID, Kind: "namespace", DomainID: domain.ID}, now)
	public, _, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := d.RedeemPublisherEnrollment(ctx, enrollment.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	request := AllocateServiceRequest{Invocation: mustOpaqueID(t, opaqueid.InvocationPrefix), Configuration: ProjectServiceConfiguration{Target: "localhost:3000"}}
	service, err := d.AllocatePublisherService(ctx, publisher, request, now)
	if err != nil {
		t.Fatal(err)
	}
	ns := members[0].MemberSlug + "." + team.DisplayName + "." + domain.CanonicalDomain
	if publisher.Scope.Namespace != ns || !strings.HasSuffix(service.Endpoint.Hostname, "."+ns) {
		t.Fatal("allocation escaped the member's namespace")
	}
	if _, err := d.pool.Exec(ctx, `UPDATE control.teams SET display_name='renamed' WHERE id=$1`, team.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllocatePublisherService(ctx, publisher, request, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("reused a grant under the old team name", err)
	}
}

func TestIntegrationPublisherAllocationIntentAndLease(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "allocation_intent")
	r := oidcRouteRequest(t, d, now)
	enrollment := publisherEnrollment(t, d, r, PublisherScope{TeamID: r.TeamID, Kind: "namespace", DomainID: r.DomainID}, now)
	public, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
	if err != nil {
		t.Fatal(err)
	}
	request := AllocateServiceRequest{Invocation: invocation, Configuration: ProjectServiceConfiguration{
		Target: "https://app.internal:3000", TargetTLS: &ProjectTargetTLS{Hostname: "app.internal"},
		RequirePostQuantum: new(true), HTTP: &config.HTTPService{Access: &config.Access{Mode: "restricted", IP: []string{"192.0.2.0/24"}}, Limits: &config.WorkLimits{Total: new(10)}},
	}}
	service, err := d.AllocatePublisherService(t.Context(), p, request, now)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := d.serviceConfiguration(t.Context(), controlstatedb.New(d.pool), service.ID)
	if err != nil || saved == nil || saved.Target != "app.internal:3000" || saved.TargetTLS == nil ||
		saved.TargetTLS.Hostname != "app.internal" || saved.HTTP.Access.IP[0] != "192.0.2.0/24" || !service.RequirePostQuantum || service.ExpiresAt != nil {
		t.Fatal("allocation lost protected normalized declaration or invented a hard lifetime", err)
	}
	retry := request
	retry.Configuration = *saved
	again, err := d.AllocatePublisherService(t.Context(), p, retry, now)
	if err != nil || !reflect.DeepEqual(service, again) {
		t.Fatal("normalized equivalent intent did not recover its original service", err)
	}
	for _, change := range []func(*ProjectServiceConfiguration){
		func(s *ProjectServiceConfiguration) { s.Target = "other.internal:3000" },
		func(s *ProjectServiceConfiguration) { s.TargetTLS = &ProjectTargetTLS{Hostname: "other.internal"} },
		func(s *ProjectServiceConfiguration) { s.RequirePostQuantum = new(false) },
		func(s *ProjectServiceConfiguration) { s.Public = new(false) },
		func(s *ProjectServiceConfiguration) {
			s.HTTP = &config.HTTPService{Access: &config.Access{Mode: "anonymous"}}
		},
		func(s *ProjectServiceConfiguration) {
			s.HTTP = &config.HTTPService{Access: &config.Access{IP: []string{"198.51.100.0/24"}}}
		},
		func(s *ProjectServiceConfiguration) {
			s.HTTP = &config.HTTPService{Limits: &config.WorkLimits{Total: new(20)}}
		},
		func(s *ProjectServiceConfiguration) { s.Traffic = &trafficlimits.Selection{Connections: new(10)} },
	} {
		changed := request
		change(&changed.Configuration)
		if _, err := d.AllocatePublisherService(t.Context(), p, changed, now); !errors.Is(err, ErrServiceConflict) {
			t.Fatal("changed invocation intent did not conflict", err)
		}
	}
	_, _, _, _ = publishRunPrerequisitesInDatabase(t, d, now, nil)
	prepared, err := d.PrepareServiceRun(t.Context(), service.ID, p, "namespace-allocation", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.PublisherIdentityID != p.ID || prepared.PublisherGrantID != p.GrantID || prepared.PublisherKeyID != p.KeyID ||
		prepared.CertificatePlan.Scope != service.Endpoint.Hostname || !reflect.DeepEqual(prepared.CertificatePlan.Identifiers, []string{service.Endpoint.Hostname}) {
		t.Fatal("namespace service changed its root authority or borrowed a wildcard")
	}
	run, err := d.StartServiceRun(t.Context(), service.ID, prepared.RunID, prepared.RunNumber, p, now)
	if err != nil {
		t.Fatal(err)
	}
	for elapsed := 30 * time.Second; elapsed <= 3*time.Minute; elapsed += 30 * time.Second {
		if _, err := d.HeartbeatServiceRun(t.Context(), service.ID, run.RunID, run.Token, now.Add(elapsed), ServiceRunHealth{StreamCapacity: 64}); err != nil {
			t.Fatal("sliding run lease became a hard two-minute service lifetime", err)
		}
	}
	if _, err := d.AllocatePublisherService(t.Context(), p, request, now.Add(3*time.Minute)); err != nil {
		t.Fatal("active allocation recovery expired without a fixed deadline", err)
	}
}

func TestIntegrationConnectorOnlyPublisherAllocationDoesNotQueueEndpointDNS(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	access := f.namespace(t)
	request := temporaryRequest(t)
	request.Configuration.Public = new(false)
	saved, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now)
	if err != nil || saved.Endpoint == nil || saved.Endpoint.Public || saved.Endpoint.Port != 443 {
		t.Fatal("private allocation did not preserve its logical HTTP endpoint", err)
	}
	var state string
	var public, automation bool
	err = f.d.pool.QueryRow(t.Context(), `SELECT public, dns_automation, dns_state FROM control.service_endpoints
		WHERE service_id=$1 AND retired_at IS NULL`, saved.ID).Scan(&public, &automation, &state)
	if err != nil || public || automation || state != "unmanaged" {
		t.Fatal("private allocation enabled public endpoint DNS", err)
	}
	retry, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now)
	if err != nil || !reflect.DeepEqual(saved, retry) {
		t.Fatal("private allocation retry changed the service or exposure", err)
	}
	request.Configuration.Public = nil
	if _, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("retry could change private allocation to public", err)
	}
	if err := f.d.DeletePublisherService(t.Context(), access.PublisherIdentity, saved.ID, f.now); err != nil {
		t.Fatal("cleanup did not own the exact private allocation", err)
	}
}

func TestIntegrationDeploymentAllocationFixedExpiryAndCurrentApproval(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	access := f.namespace(t)
	app := f.host.access(t, f.d, f.project, true)
	request := temporaryRequest(t)
	if _, err := f.d.pool.Exec(t.Context(), `UPDATE control.publisher_grants SET expires_at=$2 WHERE id=$1`, access.GrantID, f.now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	deadline := f.now.Add(15*time.Minute + 137*time.Nanosecond)
	request.ExpiresAt = &deadline
	service, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now)
	if err != nil || service.ExpiresAt == nil || !service.ExpiresAt.Before(deadline) {
		t.Fatal("caller deadline was not clipped to the parent grant", err)
	}
	captured := *service.ExpiresAt
	if _, err := f.d.pool.Exec(t.Context(), `UPDATE control.publisher_grants SET expires_at=$2 WHERE id=$1`, access.GrantID, deadline.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	again, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, request, f.now)
	if err != nil || again.ExpiresAt == nil || !again.ExpiresAt.Equal(captured) {
		t.Fatal("retry extended a captured fixed deadline", err)
	}
	changed := request
	changed.ExpiresAt = nil
	if _, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, changed, f.now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("retry changed its requested fixed deadline", err)
	}
	anonymous := temporaryRequest(t)
	anonymous.Configuration.HTTP = &config.HTTPService{Access: &config.Access{Mode: "anonymous"}}
	public, err := f.d.AllocatePublisherService(t.Context(), access.PublisherIdentity, anonymous, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.pool.Exec(t.Context(), `UPDATE control.publisher_grants SET revoked_at=$2 WHERE id=$1`, access.GrantID, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.GetServiceForPublisher(t.Context(), public.ID, access.PublisherIdentity, f.now); err == nil {
		t.Fatal("anonymous allocation survived namespace revocation")
	}
	if err := f.d.DeletePublisherService(t.Context(), access.PublisherIdentity, public.ID, f.now); err == nil {
		t.Fatal("publisher deleted without current required temporary approval")
	}
	if _, err := f.d.GetServiceForPublisher(t.Context(), service.ID, access.PublisherIdentity, f.now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("restricted allocation survived namespace revocation", err)
	}
	if _, err := f.d.GetServiceForPublisher(t.Context(), f.production.Services["web"].ID, app.PublisherIdentity, f.now); err != nil {
		t.Fatal("temporary approval changed independent named approval", err)
	}
}
