package state

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func testInstallation(r ApplyProjectConfigurationRequest, name, compute string) VerifiedInstallation {
	p := VerifiedInstallation{
		TeamID: r.TeamID, VerifiedAt: r.Now, ApproveBefore: r.Now.Add(time.Hour),
		IntegrationSpec: IntegrationSpec{Name: name, Provider: "aws", Compute: compute, AccountID: "123456789012", Region: "us-west-2"},
		ResourceID:      "arn:aws:cloudformation:us-west-2:123456789012:stack/" + name + "/instance",
		RuntimeIdentity: "arn:aws:iam::123456789012:role/" + name,
	}
	if compute == "microvm" {
		p.LauncherARN = "arn:aws:lambda:us-west-2:123456789012:function:" + name
	}
	return p
}

func approveTestInstallation(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, p VerifiedInstallation) Integration {
	t.Helper()
	ref, err := d.RecordVerifiedInstallation(t.Context(), p, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	i, err := d.ApproveIntegration(t.Context(), r.TeamID, r.ActorID, ref, r.Now)
	if err != nil || !i.Paired || !i.CanUse || i.IntegrationSpec != p.IntegrationSpec {
		t.Fatal("approve verified installation", i, err)
	}
	return i
}

func TestIntegrationInfrastructureApprovalAndAssignments(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "assignments")
	ctx := t.Context()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	proof := testInstallation(r, "aws-production", "ecs")
	r.Via = proof.Name
	pending, err := d.CreateIntegration(ctx, r.TeamID, r.ActorID, proof.IntegrationSpec, now)
	if err != nil || pending.Paired {
		t.Fatal("create pending integration", err)
	}
	if _, err := d.ApplyProjectConfiguration(ctx, r); !errors.Is(err, ErrIntegrationPending) {
		t.Fatal("pending integration accepted assignment", err)
	}
	proof.RequestedIntegrationID = pending.ID
	wrong := proof
	wrong.AccountID = "999999999999"
	if _, err := d.RecordVerifiedInstallation(ctx, wrong, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("accepted proof from another account", err)
	}
	ref, err := d.RecordVerifiedInstallation(ctx, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApproveIntegration(ctx, r.TeamID, r.ActorID, ref, proof.ApproveBefore); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("accepted expired verification", err)
	}
	other := finalVisitorIdentity(t, d, now, "other@example.test")
	if _, err := d.ApproveIntegration(ctx, r.TeamID, other, ref, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("possession of setup reference conferred approval", err)
	}
	if _, err := d.ApplyProjectConfiguration(ctx, r); !errors.Is(err, ErrIntegrationPending) {
		t.Fatal("infrastructure proof alone conferred authority", err)
	}
	first, err := d.ApproveIntegration(ctx, r.TeamID, r.ActorID, ref, now)
	if err != nil || first.ID != pending.ID {
		t.Fatal("pairing changed identity", err)
	}
	initial, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil || !opaqueid.Valid(initial.AssignmentID, opaqueid.IntegrationAssignmentPrefix) || initial.Via != proof.Name {
		t.Fatal("initial assignment", err)
	}
	if err := d.RemoveIntegration(ctx, r.TeamID, r.ActorID, first.ID, now); !errors.Is(err, ErrIntegrationInUse) {
		t.Fatal("removed assigned integration", err)
	}
	if err := d.RenameIntegration(ctx, r.TeamID, r.ActorID, first.ID, "shared", now); err != nil {
		t.Fatal(err)
	}
	retry := proof
	retry.VerifiedAt = proof.ApproveBefore.Add(time.Second)
	retry.ApproveBefore = retry.VerifiedAt.Add(time.Hour)
	if repeated, err := d.RecordVerifiedInstallation(ctx, retry, retry.VerifiedAt); err != nil || repeated != ref {
		t.Fatal("repeat setup lost the approved installation", err)
	}
	if team, err := d.IntegrationSetupTeam(ctx, retry.Provider, ref, retry.VerifiedAt); err != nil || team != r.TeamID {
		t.Fatal("approved setup URL expired", err)
	}
	if review, err := d.ReviewIntegration(ctx, r.TeamID, r.ActorID, ref, retry.VerifiedAt); err != nil || !review.Paired || review.ID != first.ID || review.Name != "shared" || review.Installation != nil {
		t.Fatal("setup URL did not follow the approved installation", err)
	}
	retry.RuntimeRoleID = "another-role"
	if _, err := d.RecordVerifiedInstallation(ctx, retry, retry.VerifiedAt); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("changed role inherited the approved installation", err)
	}
	r.Via = "shared"
	same, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil || same.AssignmentID != initial.AssignmentID || same.Revision != initial.Revision || same.Via != "shared" {
		t.Fatal("rename or retry changed authority", err)
	}
	var membership string
	if err := d.pool.QueryRow(ctx, `SELECT id FROM control.team_memberships WHERE team_id=$1 AND identity_id=$2`, r.TeamID, r.ActorID).Scan(&membership); err != nil {
		t.Fatal(err)
	}
	if err := d.SetIntegrationUse(ctx, r.TeamID, r.ActorID, first.ID, membership, false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApplyProjectConfiguration(ctx, r); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("project management bypassed revoked use permission on unchanged push", err)
	}
	second := approveTestInstallation(t, d, r, testInstallation(r, "aws-next", "microvm"))
	r.ExpectedRevision, r.Via = initial.Revision, second.Name
	changed, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil || changed.AssignmentID == initial.AssignmentID || changed.Revision != initial.Revision+1 ||
		changed.Services[0].ServiceID != initial.Services[0].ServiceID {
		t.Fatal("switch did not replace only assignment authority", err)
	}
	var revoked bool
	if err := d.pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM control.integration_assignments WHERE id=$1`, initial.AssignmentID).Scan(&revoked); err != nil || !revoked {
		t.Fatal("previous assignment still active", err)
	}
	if err := d.RemoveIntegration(ctx, r.TeamID, r.ActorID, first.ID, now); err != nil {
		t.Fatal(err)
	}
	pending, err = d.CreateIntegration(ctx, r.TeamID, r.ActorID, proof.IntegrationSpec, now)
	if err != nil || pending.ID == first.ID || pending.Paired || pending.CanUse {
		t.Fatal("name reuse inherited approval", err)
	}
	if _, err := d.ApproveIntegration(ctx, r.TeamID, r.ActorID, ref, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("old proof paired recreated name", err)
	}
	r.ExpectedRevision, r.Via = changed.Revision, proof.Name
	if _, err := d.ApplyProjectConfiguration(ctx, r); !errors.Is(err, ErrIntegrationPending) {
		t.Fatal("name reuse inherited assignment", err)
	}
	page, err := d.ListIntegrations(ctx, r.TeamID, r.ActorID, "", now)
	if err != nil || len(page.Integrations) != 2 || page.Integrations[0].ID != second.ID || page.Integrations[1].Paired {
		t.Fatal("integration inventory", page, err)
	}
}

func testOnDemandEnvironment(t *testing.T, d *Database, now time.Time, domain string) (ApplyProjectConfigurationRequest, AppliedProjectConfiguration, VisitorSubject) {
	t.Helper()
	ctx := t.Context()
	session, err := createTestControlSession(ctx, d, domain, time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	r := ApplyProjectConfigurationRequest{TeamID: session.Identity.Memberships[0].TeamID, ActorID: session.Identity.Identity.ID,
		ProjectKey: "checkout", SourceFingerprint: strings.Repeat("a", 64), Now: now,
		Configuration: ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{}}}
	r.Configuration.Services["orders"] = ProjectServiceConfiguration{Protocol: "postgres",
		TargetDiscovery: &ProjectTargetDiscovery{Type: "rds", Instance: new("orders")}, Access: &ProjectServiceAccess{Team: true}}
	r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "http://web.internal", Access: &ProjectServiceAccess{Team: true}}
	r = selectedProjectRequest(r, "production")
	i := approveTestInstallation(t, d, r, testInstallation(r, "on-demand", "microvm"))
	r.Via = i.Name
	saved, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil || len(saved.Services) != 2 || saved.Configuration.Services["orders"].TargetDiscovery.Region != i.Region ||
		r.Configuration.Services["orders"].TargetDiscovery.Region != "" {
		t.Fatal("assignment did not resolve RDS in the integration region", err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := d.EnrollVisitorDevice(ctx, r.ActorID, public, now)
	if err != nil {
		t.Fatal(err)
	}
	return r, saved, VisitorSubject{Kind: tunnelv1.VisitorHumanDevice, IdentityID: r.ActorID, DeviceID: device.ID}
}

const fixtureVM = "microvm-01234567-89ab-cdef-0123-456789abcdef"

func testPublisherProof(t *testing.T, installation VerifiedInstallation, integration, instance, activation string, now time.Time) (VerifiedPublisher, publisherproof.PrivateKey) {
	t.Helper()
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return VerifiedPublisher{IntegrationID: integration, ResourceID: installation.ResourceID, RuntimeIdentity: installation.RuntimeIdentity,
		Compute: installation.Compute, ComputeID: instance, ActivationID: activation, PublicKey: public, VerifiedAt: now, ExpiresAt: now.Add(2 * time.Minute)}, private
}

func integrationPublisherAccess(t *testing.T, d *Database, publisher IntegrationPublisher, index int, key publisherproof.PrivateKey, now time.Time) PublisherAccess {
	t.Helper()
	p := PublisherIdentity{ID: publisher.ID, KeyID: publisher.KeyID, GrantID: publisher.Assignments[index].GrantID}
	access := publisherAccess(t, d, p, key, "", now)
	if access.Until.After(publisher.ExpiresAt) {
		t.Fatal("access outlived provider proof")
	}
	return access
}

func TestIntegrationDisposablePublisherAssignments(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "integration_publishers")
	ctx := t.Context()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	installation := testInstallation(r, "aws-production", "ecs")
	a := approveTestInstallation(t, d, r, installation)
	b := approveTestInstallation(t, d, r, testInstallation(r, "aws-secondary", "ecs"))
	proof, private := testPublisherProof(t, installation, a.ID, "task-1", "", now)
	warm, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(warm.Assignments) != 0 || !strings.HasPrefix(warm.DisplayID, "p-") {
		t.Fatal("warm task before first push", err)
	}
	for _, change := range []func(*VerifiedPublisher){
		func(p *VerifiedPublisher) { p.ResourceID += "-other" },
		func(p *VerifiedPublisher) { p.RuntimeIdentity += "-other" },
		func(p *VerifiedPublisher) { p.ComputeID = "task-2" },
		func(p *VerifiedPublisher) { p.IntegrationID = b.ID },
		func(p *VerifiedPublisher) { p.ActivationID = "activation" },
		func(p *VerifiedPublisher) { p.PublicKey, _, _ = publisherproof.GenerateKey() },
	} {
		other := proof
		change(&other)
		if _, err := d.RegisterIntegrationPublisher(ctx, other, now); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("accepted changed task identity", err)
		}
	}
	r.Via = a.Name
	r.Configuration.Services["db"] = ProjectServiceConfiguration{Protocol: "postgres", Target: "db.internal:5432"}
	r.ServiceDeclarations["db"] = "postgres"
	push := func() AppliedProjectConfiguration {
		t.Helper()
		saved, err := d.ApplyProjectConfiguration(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		r.ExpectedRevision = saved.Revision
		return saved
	}
	saved := push()
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || pub.ID != warm.ID || pub.KeyID != warm.KeyID || len(pub.Assignments) != 1 || pub.Assignments[0].ID != saved.AssignmentID {
		t.Fatal("warm task did not pick up first assignment", err)
	}
	access := integrationPublisherAccess(t, d, pub, 0, private, now)
	env, err := d.AssignedEnvironment(ctx, access.Token, now)
	if err != nil || env.AssignmentID != saved.AssignmentID || len(env.Services) != 2 || env.Services[0].Configuration.Protocol != "postgres" {
		t.Fatal("missing assigned services", err)
	}
	registerCertificatePlanRelays(t, d, now)
	var runs []ServiceRunPreparation
	prepare := func(access PublisherAccess, serviceID string, key string) (ServiceRunPreparation, error) {
		t.Helper()
		service, err := d.GetService(ctx, serviceID, r.ActorID)
		if err != nil {
			t.Fatal(err)
		}
		return d.PrepareServiceRun(ctx, service.ID, access.PublisherIdentity, key, now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	}
	for _, s := range env.Services {
		run, err := prepare(access, s.ServiceID, "prepare")
		if err != nil || run.PublisherGrantID != pub.Assignments[0].GrantID || run.ExpiresAt.After(proof.ExpiresAt) {
			t.Fatal("one assignment must publish all included protocols", s.Service, err)
		}
		plan := run.CertificatePlan
		if plan.Scope != run.Hostname || len(plan.Identifiers) != 1 || plan.Identifiers[0] != run.Hostname {
			t.Fatal("default certificate must cover only its service", s.Service, plan.Identifiers)
		}
		runs = append(runs, run)
	}
	if runs[0].CertificatePlan.CacheKey == runs[1].CertificatePlan.CacheKey {
		t.Fatal("sibling services shared a certificate")
	}
	other, key := testPublisherProof(t, installation, a.ID, "task-2", "", now)
	replica, err := d.RegisterIntegrationPublisher(ctx, other, now)
	if err != nil || replica.ID == pub.ID || replica.DisplayID == pub.DisplayID || replica.Assignments[0].GrantID == pub.Assignments[0].GrantID {
		t.Fatal("replica reused publisher identity", err)
	}
	second := integrationPublisherAccess(t, d, replica, 0, key, now)
	if run, err := prepare(second, env.Services[1].ServiceID, "prepare"); err != nil || run.RunID == runs[1].RunID || run.CertificatePlan.CacheKey != runs[1].CertificatePlan.CacheKey {
		t.Fatal("replica must have an independent run with the same service certificate", err)
	}
	delete(r.Configuration.Services, "db")
	if updated := push(); updated.AssignmentID != saved.AssignmentID || len(updated.Publishers) != 2 {
		t.Fatal("service edit changed assignment or lost a replica", updated.Publishers)
	} else {
		for _, observation := range updated.Publishers {
			if observation.Service != "web" || observation.State != "preparing" || observation.Publisher == nil {
				t.Fatal("unexpected publisher after removing db", observation)
			}
		}
	}
	open := func(run ServiceRunPreparation) bool {
		t.Helper()
		var live bool
		if err := d.pool.QueryRow(ctx, `SELECT closed_at IS NULL FROM control.service_runs WHERE id=$1`, run.RunID).Scan(&live); err != nil {
			t.Fatal(err)
		}
		return live
	}
	if open(runs[0]) || !open(runs[1]) {
		t.Fatal("removal affected the wrong runs")
	}
	if remaining, err := d.AssignedEnvironment(ctx, access.Token, now); err != nil || len(remaining.Services) != 1 || remaining.Services[0].Service != "web" {
		t.Fatal("removed service still assigned", err)
	}
	r.Via = b.Name
	push()
	if open(runs[1]) {
		t.Fatal("reassignment retained run")
	}
	r.Via = a.Name
	back := push()
	if back.AssignmentID == saved.AssignmentID || len(back.Publishers) != 1 || back.Publishers[0].Publisher != nil || back.Publishers[0].State != "unavailable" {
		t.Fatal("reassignment revived original assignment or its publishers", back.Publishers)
	}
	if _, err := d.AssignedEnvironment(ctx, access.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("old token read new assignment", err)
	}
	if _, err := prepare(access, env.Services[1].ServiceID, "stale"); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("old scope reused after A -> B -> A", err)
	}
	proof.VerifiedAt = now.Add(time.Minute)
	proof.ExpiresAt = proof.VerifiedAt.Add(2 * time.Minute)
	current, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt)
	if err != nil || current.ID != pub.ID || current.Assignments[0].ID != back.AssignmentID || current.Assignments[0].GrantID == pub.Assignments[0].GrantID {
		t.Fatal("replacement assignment missing", err)
	}
	renewed := integrationPublisherAccess(t, d, current, 0, private, proof.VerifiedAt)
	if _, err := prepare(renewed, env.Services[1].ServiceID, "new"); err != nil {
		t.Fatal(err)
	}
	proof.VerifiedAt = proof.ExpiresAt
	proof.ExpiresAt = proof.VerifiedAt.Add(time.Minute)
	if _, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("expired task resumed", err)
	}
}

func TestIntegrationPublisherEnvironmentIsolation(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "integration_scopes")
	ctx := t.Context()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	installation := testInstallation(r, "shared", "ecs")
	i := approveTestInstallation(t, d, r, installation)
	r.Via = i.Name
	production, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Deployment = "staging"
	r.ExpectedRevision = production.Revision
	r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "http://staging.internal:8080"}
	staging, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	proof, key := testPublisherProof(t, installation, i.ID, "task-1", "", now)
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(pub.Assignments) != 2 {
		t.Fatal("shared integration lost an environment", err)
	}
	registerCertificatePlanRelays(t, d, now)
	for idx, saved := range []AppliedProjectConfiguration{production, staging} {
		access := integrationPublisherAccess(t, d, pub, idx, key, now)
		env, err := d.AssignedEnvironment(ctx, access.Token, now)
		if err != nil || env.AssignmentID != saved.AssignmentID || len(env.Services) != 1 || env.Services[0].ServiceID != saved.Services[0].ServiceID ||
			env.Services[0].Configuration.Target != saved.Configuration.Services["web"].Target {
			t.Fatal("crossed assignment boundaries", err)
		}
		own := saved.Services[0].ServiceID
		other := staging.Services[0].ServiceID
		if idx == 1 {
			other = production.Services[0].ServiceID
		}
		if _, err := d.GetServiceForPublisher(ctx, other, access.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("sibling service was visible", err)
		}
		service, err := d.GetServiceForPublisher(ctx, own, access.PublisherIdentity, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.PrepareServiceRun(ctx, own, access.PublisherIdentity, "run", now, ServiceRunRequest{Metadata: service.ServiceMetadata}); err != nil {
			t.Fatal("independent service run", err)
		}
	}
	// an older serving process can still mint an exact grant. the shared
	// database permission function must reject it on assigned services.
	member, err := controlstatedb.New(d.pool).GetTeamActorContext(ctx, controlstatedb.GetTeamActorContextParams{TeamID: r.TeamID, IdentityID: r.ActorID})
	if err != nil {
		t.Fatal(err)
	}
	service, err := d.GetService(ctx, production.Services[0].ServiceID, r.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, _ := reviewPublisher(t, d, service, r.ActorID, member.ActorMembershipID, uint64(member.PolicyRevision), now)
	if _, err := d.PrepareServiceRun(ctx, service.ID, unrelated, "unrelated", now, ServiceRunRequest{Metadata: service.ServiceMetadata}); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("unrelated exact grant bypassed integration assignment", err)
	}
}

func TestIntegrationAssignmentCertificateRecovery(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "assignment_certificates")
	ctx := t.Context()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	installation := testInstallation(r, "primary", "ecs")
	primary := approveTestInstallation(t, d, r, installation)
	other := approveTestInstallation(t, d, r, testInstallation(r, "secondary", "ecs"))
	registerCertificatePlanRelays(t, d, now)
	push := func(name string) AppliedProjectConfiguration {
		t.Helper()
		r.Via = name
		saved, err := d.ApplyProjectConfiguration(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		r.ExpectedRevision = saved.Revision
		return saved
	}
	saved := push(primary.Name)
	start := func(task string) (ServiceRunPreparation, ServiceRunState) {
		t.Helper()
		proof, key := testPublisherProof(t, installation, primary.ID, task, "", now)
		pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
		if err != nil {
			t.Fatal(err)
		}
		access := integrationPublisherAccess(t, d, pub, 0, key, now)
		service, err := d.GetServiceForPublisher(ctx, saved.Services[0].ServiceID, access.PublisherIdentity, now)
		if err != nil {
			t.Fatal(err)
		}
		prep, err := d.PrepareServiceRun(ctx, service.ID, access.PublisherIdentity, task, now, ServiceRunRequest{Metadata: service.ServiceMetadata})
		if err != nil {
			t.Fatal(err)
		}
		run, err := d.StartServiceRun(ctx, service.ID, prep.RunID, prep.RunNumber, access.PublisherIdentity, now)
		if err != nil {
			t.Fatal(err)
		}
		return prep, run
	}
	a, first := start("task-1")
	b, second := start("task-2")
	if a.PublisherIdentityID == b.PublisherIdentityID || a.CertificatePlan.CacheKey != b.CertificatePlan.CacheKey {
		t.Fatal("replicas need independent identities and one certificate plan")
	}
	issued := createPlanIssuanceWork(t, d, now, first, a.CertificatePlan, true, nil)
	install := func(run ServiceRunState) error {
		return d.MarkServiceCertificateInstalled(ctx, run.ServiceID, run.RunID, run.Token, issued.ID, run.RunNumber, *issued.NotAfter, now)
	}
	if err := install(first); err != nil {
		t.Fatal(err)
	}
	if err := install(second); err != nil {
		t.Fatal("replacement could not acknowledge the shared certificate", err)
	}
	pending := createPlanIssuanceWork(t, d, now, first, a.CertificatePlan, false, nil)
	if err := d.CloseServiceRun(ctx, first.ServiceID, first.RunID, first.Token, now); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.CreateServiceCertificateIssuance(ctx, second.ServiceID, second.RunID, second.Token,
		pending.Account.DirectoryURL, "recover", second.RunNumber, pending.CSRDER, now)
	if err != nil || recovered.NewOrder || recovered.ID != pending.ID || recovered.ServiceRunID != first.RunID ||
		recovered.PublisherIdentityID != b.PublisherIdentityID || recovered.State != "authorizing" {
		t.Fatal("closing the first process lost or duplicated renewal", err)
	}
	if _, err := d.GetServiceCertificateIssuance(ctx, second.ServiceID, second.RunID, second.Token, pending.ID, now); err != nil {
		t.Fatal("could not poll shared renewal", err)
	}
	push(other.Name)
	back := push(primary.Name)
	c, third := start("task-3")
	if back.Services[0].ServiceID != first.ServiceID || c.CertificatePlan.CacheKey == a.CertificatePlan.CacheKey {
		t.Fatal("reassignment must preserve the service but replace certificate ownership")
	}
	if err := install(third); !errors.Is(err, ErrCertificateIssuanceInvalid) {
		t.Fatal("new assignment inherited the previous installation", err)
	}
	if _, err := d.GetServiceCertificateIssuance(ctx, third.ServiceID, third.RunID, third.Token, issued.ID, now); !errors.Is(err, ErrCertificateIssuanceNotFound) {
		t.Fatal("previous order visible after reassignment", err)
	}
}

func TestIntegrationAssignmentAuthorityWaits(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "integration_waits")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	installation := testInstallation(r, "primary", "ecs")
	i := approveTestInstallation(t, d, r, installation)
	other := approveTestInstallation(t, d, r, testInstallation(r, "secondary", "ecs"))
	r.Via = i.Name
	push := func() <-chan error {
		done := make(chan error, 1)
		workers.Go(func() { _, err := d.ApplyProjectConfiguration(ctx, r); done <- err })
		return done
	}
	// a first push holds its selected integration while waiting on the
	// project. removal must see the committed assignment after that wait.
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if err := lockProjectSource(ctx, gate, r.TeamID, r.ProjectKey); err != nil {
		t.Fatal(err)
	}
	pushed := push()
	writer := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), pushed)
	removed := make(chan error, 1)
	workers.Go(func() { removed <- d.RemoveIntegration(ctx, r.TeamID, r.ActorID, i.ID, now) })
	waitForPostgresBlock(t, ctx, d, writer, removed)
	if err := d.RemoveIntegration(ctx, r.TeamID, r.ActorID, other.ID, now); err != nil {
		t.Fatal("unrelated integration blocked", err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, pushed); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, removed); !errors.Is(err, ErrIntegrationInUse) {
		t.Fatal("removed assigned integration", err)
	}

	proof, _ := testPublisherProof(t, installation, i.ID, "task-1", "", now)
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	gate, err = d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := gate.Exec(ctx, "SELECT id FROM control.publisher_grants WHERE id=$1 FOR UPDATE", pub.Assignments[0].GrantID); err != nil {
		t.Fatal(err)
	}
	proof.VerifiedAt = pub.ExpiresAt.Add(-100 * time.Millisecond)
	proof.ExpiresAt = proof.VerifiedAt.Add(2 * time.Minute)
	renewed := make(chan error, 1)
	workers.Go(func() { _, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt); renewed <- err })
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), renewed)
	sibling, _ := testPublisherProof(t, installation, i.ID, "task-2", "", now)
	if _, err := d.RegisterIntegrationPublisher(ctx, sibling, now); err != nil {
		t.Fatal("unrelated task blocked", err)
	}
	waitPastAdmissionDeadline(t, ctx)
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, renewed); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("lease revived across wait", err)
	}
	var until time.Time
	if err := d.pool.QueryRow(ctx, "SELECT lease_expires_at FROM control.integration_publishers WHERE publisher_identity_id=$1", pub.ID).Scan(&until); err != nil || !until.Equal(pub.ExpiresAt) {
		t.Fatal("renewal did not roll back", err)
	}

	// let revocation take the integration lock before a retry of the same
	// push. the retry must read use permission after acquiring its lock.
	gate, err = d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	var membership string
	if err := gate.QueryRow(ctx, "SELECT membership_id FROM control.integration_users WHERE integration_id=$1 FOR UPDATE", i.ID).Scan(&membership); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	workers.Go(func() { revoked <- d.SetIntegrationUse(ctx, r.TeamID, r.ActorID, i.ID, membership, false, now) })
	writer = waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), revoked)
	pushed = push()
	waitForPostgresBlock(t, ctx, d, writer, pushed)
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, revoked); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, pushed); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("retry bypassed revocation", err)
	}
}

func checkMicroVMPublisher(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, demand *MicroVMDemand, now time.Time) PublisherAccess {
	t.Helper()
	ctx := t.Context()
	var id string
	if err := d.pool.QueryRow(ctx, `SELECT integration_id FROM control.integration_assignments WHERE id=$1`, demand.AssignmentID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	proof, key := testPublisherProof(t, testInstallation(r, r.Via, "microvm"), id, fixtureVM, demand.ActivationID, now)
	wrong := proof
	wrong.ComputeID = "microvm-99999999-89ab-cdef-0123-456789abcdef"
	if _, err := d.RegisterIntegrationPublisher(ctx, wrong, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("another VM claimed activation", err)
	}
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(pub.Assignments) != 1 || pub.Assignments[0].ID != demand.AssignmentID {
		t.Fatal("VM registration", err)
	}
	access := integrationPublisherAccess(t, d, pub, 0, key, now)
	proof.VerifiedAt = now.Add(15 * time.Second)
	proof.ExpiresAt = proof.VerifiedAt.Add(2 * time.Minute)
	renewed, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt)
	if err != nil || renewed.Assignments[0] != pub.Assignments[0] || !renewed.ExpiresAt.Equal(proof.ExpiresAt) {
		t.Fatal("VM renewal", err)
	}
	return access
}

func TestIntegrationMicroVMColdStartOwnership(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "cold_demand")
	r, saved, subject := testOnDemandEnvironment(t, d, now, "tunnels.example.test")
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	service := saved.Services[0].ServiceID
	if status, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, r.Deployment); err != nil ||
		status.Compute != "microvm" || status.Region != "us-west-2" || len(status.Publishers) != 2 || status.Publishers[0].State != "idle" || status.Publishers[1].Publisher != nil {
		t.Fatal("cold environment status", status.Publishers, err)
	}
	invalid := subject
	invalid.DeviceID = mustOpaqueID(t, "vdev_")
	if _, err := d.SelectVisitorServiceRun(ctx, service, invalid, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("visitor without access triggered launch", err)
	}
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, now); !errors.Is(err, ErrInsufficientRelayServices) {
		t.Fatal("missing relay placement triggered launch", err)
	}
	registerCertificatePlanRelays(t, d, now)
	if _, err := d.SelectDeviceServiceRun(ctx, service, subject.IdentityID, subject.DeviceID, "p-abcdefghijkl", now); !errors.Is(err, ErrPublisherUnavailable) {
		t.Fatal("missing publisher must fail before dispatch", err)
	}
	if _, err := d.selectVisitorServiceRun(ctx, service, subject, now, now, ""); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("expired source triggered launch", err)
	}
	var n int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.microvm_activations`).Scan(&n); err != nil || n != 0 {
		t.Fatal("push, status or denied access activated compute", n, err)
	}
	const requests = 100
	workers := newIntegrationWorkers(t, cancel)
	results := make(chan error, requests)
	start := make(chan struct{})
	for index := range requests {
		workers.Go(func() {
			<-start
			_, err := d.SelectVisitorServiceRun(ctx, saved.Services[index%2].ServiceID, subject, now)
			results <- err
		})
	}
	close(start)
	var first, launch *MicroVMDemand
	for range requests {
		err := awaitIntegrationResult(t, ctx, results)
		var demand *MicroVMDemand
		if !errors.As(err, &demand) || demand.AssignmentID != saved.AssignmentID {
			t.Fatal("cold demand", err)
		}
		if first == nil {
			first = demand
		}
		if first.ActivationID != demand.ActivationID || !first.LaunchBefore.Equal(demand.LaunchBefore) {
			t.Fatal("concurrent demand split activation")
		}
		if demand.LauncherARN != "" {
			if launch != nil {
				t.Fatal("duplicate dispatch")
			}
			launch = demand
		}
	}
	if launch == nil || launch.Region != "us-west-2" {
		t.Fatal("missing launch instruction")
	}
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.microvm_service_demand WHERE activation_id=$1`, launch.ActivationID).Scan(&n); err != nil || n != 2 {
		t.Fatal("lost demand for a sibling service", n, err)
	}
	for range 2 {
		if err := d.RecordMicroVMLaunch(ctx, *launch, fixtureVM); err != nil {
			t.Fatal(err)
		}
	}
	access := checkMicroVMPublisher(t, d, r, launch, now)
	if env, err := d.AssignedEnvironment(ctx, access.Token, now); err != nil || len(env.Services) != 2 {
		t.Fatal("concurrent service demand lost", err)
	}
	const wrongVM = "microvm-99999999-89ab-cdef-0123-456789abcdef"
	if err := d.RecordMicroVMLaunch(ctx, *launch, wrongVM); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("accepted a second VM", err)
	}
	if err := d.FinishPublisherActivation(ctx, access.Token, now); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishPublisherActivation(ctx, access.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("finished activation retained authority", err)
	}
	if _, err := d.AssignedEnvironment(ctx, access.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("terminating VM retained assignment access", err)
	}
	if _, err := d.GetServiceForPublisher(ctx, service, access.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("terminating VM could prepare another service", err)
	}
	if err := d.ConfirmMicroVMTermination(ctx, saved.AssignmentID, first.ActivationID, wrongVM, now.Add(time.Minute)); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("accepted another VM's termination", err)
	}
	var observation *MicroVMDemand
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, now.Add(time.Minute)); !errors.As(err, &observation) ||
		observation.MicroVMID != fixtureVM || !observation.Draining || observation.LauncherARN != launch.LauncherARN {
		t.Fatal("expected observation only during drain", err)
	}
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, now.Add(time.Minute)); !errors.As(err, &observation) ||
		observation.LauncherARN != "" || !observation.Draining {
		t.Fatal("duplicate observation", err)
	}
	if err := d.ConfirmMicroVMTermination(ctx, saved.AssignmentID, first.ActivationID, fixtureVM, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AssignedEnvironment(ctx, access.Token, now.Add(time.Minute)); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("terminated VM kept assignment", err)
	}
	next := func(at time.Time) *MicroVMDemand {
		t.Helper()
		_, err := d.SelectVisitorServiceRun(ctx, service, subject, at)
		var demand *MicroVMDemand
		if !errors.As(err, &demand) {
			t.Fatal(err)
		}
		return demand
	}
	second := next(now.Add(time.Minute))
	if second.ActivationID == first.ActivationID || second.LauncherARN == "" {
		t.Fatal("missing replacement after termination")
	}
	if err := d.RecordMicroVMLaunch(ctx, *launch, fixtureVM); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("delayed launch reply revived the old activation", err)
	}
	// lose the entire second launch response. the last possible successful
	// start was at launch_before, even if the customer has a shorter policy.
	latest := second.LaunchBefore.Add(microVMHardLimit)
	if retry := next(second.LaunchBefore.Add(-time.Second)); retry.ActivationID != second.ActivationID ||
		retry.AssignmentID != second.AssignmentID || !retry.LaunchBefore.Equal(second.LaunchBefore) ||
		retry.Region != second.Region || retry.LauncherARN != second.LauncherARN || retry.MicroVMID != "" {
		t.Fatal("recovery changed launch instruction", retry, second)
	}
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, latest.Add(-time.Minute)); !errors.Is(err, ErrLaunchUnknown) {
		t.Fatal("unknown outcome allowed overlapping launch", err)
	}
	if third := next(latest); third.ActivationID == second.ActivationID || third.LauncherARN == "" {
		t.Fatal("hard lifetime did not release the slot")
	}
}
