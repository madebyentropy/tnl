package state

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func testInstallation(r ApplyProjectConfigurationRequest, name, compute string) VerifiedInstallation {
	p := VerifiedInstallation{
		TeamID: r.TeamID, VerifiedAt: r.Now, ApproveBefore: r.Now.Add(time.Hour),
		IntegrationSpec: IntegrationSpec{Name: name, Provider: "aws", Compute: compute, AccountID: "123456789012", Region: "us-west-2"},
		ResourceID:      "arn:aws:cloudformation:us-west-2:123456789012:stack/" + name + "/instance",
		RuntimeIdentity: "arn:aws:iam::123456789012:role/" + name,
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
	if _, err := d.PushEnvironment(ctx, r); !errors.Is(err, ErrProjectConfigurationInvalid) {
		t.Fatal("created an unassigned environment", err)
	}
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
	if err != nil || first.ID != pending.ID || first.ResourceID != proof.ResourceID {
		t.Fatal("pairing changed identity", err)
	}
	initial, err := d.PushEnvironment(ctx, r)
	if err != nil || !opaqueid.Valid(initial.AssignmentID, opaqueid.IntegrationAssignmentPrefix) || initial.Via != proof.Name {
		t.Fatal("initial assignment", err)
	}
	missing := r
	missing.Via = ""
	missing.ExpectedRevision = initial.Revision
	for _, services := range []map[string]ProjectServiceConfiguration{r.Configuration.Services, {}} {
		missing.Configuration.Services = services
		if _, err := d.PushEnvironment(ctx, missing); !errors.Is(err, ErrProjectConfigurationInvalid) {
			t.Fatal("missing integration permitted replay or removal", err)
		}
	}
	if _, err := d.PushEnvironment(ctx, selectedProjectRequest(r, "local")); !errors.Is(err, ErrProjectConfigurationInvalid) {
		t.Fatal("local push accepted an integration", err)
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
	if team, err := d.IntegrationSetupTeam(ctx, ref, retry.VerifiedAt); err != nil || team != r.TeamID {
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
	second := approveTestInstallation(t, d, r, testInstallation(r, "aws-next", "ecs"))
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
	if err != nil || len(page.Integrations) != 2 || page.Integrations[0].ID != second.ID || page.Integrations[1].Paired || page.Integrations[1].ResourceID != "" {
		t.Fatal("integration inventory", page, err)
	}
}

func testOnDemandInstallation(r ApplyProjectConfigurationRequest) VerifiedInstallation {
	installation := testInstallation(r, "on-demand", "ecs")
	installation.LauncherARN = "arn:aws:lambda:us-west-2:123456789012:function:launcher"
	installation.OnDemand = true
	return installation
}

func TestIntegrationActivationModeDuringApproval(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "activation_approval")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	r := appliedProjectRequest(t, d, now)
	proof := testOnDemandInstallation(r)
	old, err := d.RecordVerifiedInstallation(ctx, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if err := lockInstallation(ctx, gate, proof.ResourceID); err != nil {
		t.Fatal(err)
	}
	// queue an update before the administrator submits the old form.
	warm := proof
	warm.OnDemand, warm.VerifiedAt = false, now.Add(time.Second)
	var current string
	updated := make(chan error, 1)
	workers.Go(func() {
		var err error
		current, err = d.RecordVerifiedInstallation(ctx, warm, warm.VerifiedAt)
		updated <- err
	})
	writer := waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), updated)
	approved := make(chan error, 1)
	workers.Go(func() {
		_, err := d.ApproveIntegration(ctx, r.TeamID, r.ActorID, old, warm.VerifiedAt)
		approved <- err
	})
	waitForPostgresBlock(t, ctx, d, writer, approved)
	approveTestInstallation(t, d, r, testInstallation(r, "another", "ecs"))
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, updated); err != nil || current == old {
		t.Fatal("pending report did not supersede the original review", err)
	}
	if err := awaitIntegrationResult(t, ctx, approved); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("approved a superseded launcher mode", err)
	}
	review, err := d.GetIntegrationSetup(ctx, r.TeamID, r.ActorID, current, warm.VerifiedAt)
	if err != nil || review.OnDemand || review.LauncherARN != proof.LauncherARN {
		t.Fatal("wrong launcher in the pending review", err)
	}
	if _, err := d.ApproveIntegration(ctx, r.TeamID, r.ActorID, current, warm.VerifiedAt); err != nil {
		t.Fatal(err)
	}
	proof.VerifiedAt = now.Add(2 * time.Second)
	changed := proof
	changed.LauncherARN += "-replacement"
	if _, err := d.RecordVerifiedInstallation(ctx, changed, changed.VerifiedAt); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("replaced an approved launcher", err)
	}
	if id, err := d.RecordVerifiedInstallation(ctx, proof, proof.VerifiedAt); err != nil || id != current {
		t.Fatal("first activation after warm approval lost its reference", err)
	}
}

func checkActivationModeChange(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, saved AppliedProjectConfiguration, subject VisitorSubject, whileWarm func()) {
	t.Helper()
	ctx := t.Context()
	original := testOnDemandInstallation(r)
	warm := original
	warm.OnDemand, warm.VerifiedAt = false, r.Now.Add(time.Second)
	ref, err := d.RecordVerifiedInstallation(ctx, warm, warm.VerifiedAt)
	if err != nil {
		t.Fatal("disable activation", err)
	}
	if _, err := d.RecordVerifiedInstallation(ctx, original, warm.VerifiedAt); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("old report re-enabled activation", err)
	}
	if _, err := d.RecordVerifiedInstallation(ctx, warm, warm.VerifiedAt); err != nil {
		t.Fatal("retry warm report", err)
	}
	status, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, r.Deployment)
	if err != nil || status.AssignmentID != saved.AssignmentID || len(status.Publishers) != 2 || status.Publishers[0].State != "unavailable" {
		t.Fatal("missing warm publisher was reported as idle or lost its assignment", err)
	}
	var demand *PublisherDemand
	if _, err := d.SelectVisitorServiceRun(ctx, saved.Services[0].ServiceID, subject, warm.VerifiedAt); err == nil || errors.As(err, &demand) {
		t.Fatal("warm connector requested a publisher", err)
	}
	if whileWarm != nil {
		whileWarm()
	}
	original.VerifiedAt = r.Now.Add(2 * time.Second)
	if changed, err := d.RecordVerifiedInstallation(ctx, original, original.VerifiedAt); err != nil || changed != ref {
		t.Fatal("enabling activation lost approval", err)
	}
	if _, err := d.RecordVerifiedInstallation(ctx, warm, original.VerifiedAt); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("old report disabled activation", err)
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
	installation := testOnDemandInstallation(r)
	i := approveTestInstallation(t, d, r, installation)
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

func testPublisherProof(t *testing.T, installation VerifiedInstallation, integration, instance string, now time.Time) (VerifiedPublisher, publisherproof.PrivateKey) {
	t.Helper()
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return VerifiedPublisher{IntegrationID: integration, ResourceID: installation.ResourceID, RuntimeIdentity: installation.RuntimeIdentity,
		Compute: installation.Compute, ComputeID: instance, PublicKey: public, VerifiedAt: now, ExpiresAt: now.Add(2 * time.Minute)}, private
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

func TestIntegrationPublisherInventoryRequiresAdministration(t *testing.T) {
	d, now, owner, team := newAuthorityTeam(t)
	ctx := t.Context()
	member := addAuthorityMember(t, d, now, owner, team.ID, "reader", TeamRoleMember)
	r := ApplyProjectConfigurationRequest{TeamID: team.ID, ActorID: owner, Now: now}
	i := approveTestInstallation(t, d, r, testInstallation(r, "shared", "ecs"))
	if err := d.SetIntegrationUse(ctx, team.ID, owner, i.ID, member.ID, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ListIntegrationPublishers(ctx, team.ID, member.IdentityID, i.ID, "", now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("use permission exposed other projects' publishers", err)
	}
	page, err := d.ListIntegrationPublishers(ctx, team.ID, owner, i.ID, "", now)
	if err != nil || len(page.Publishers) != 0 || page.NextCursor != nil {
		t.Fatal("empty integration inventory", page, err)
	}
	var activations int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.publisher_activations`).Scan(&activations); err != nil || activations != 0 {
		t.Fatal("inventory started compute", err)
	}
}

func TestIntegrationDisposablePublisherAssignments(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "integration_publishers")
	ctx := t.Context()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	r.ProjectLabel = "checkout"
	installation := testInstallation(r, "aws-production", "ecs")
	a := approveTestInstallation(t, d, r, installation)
	b := approveTestInstallation(t, d, r, testInstallation(r, "aws-secondary", "ecs"))
	proof, private := testPublisherProof(t, installation, a.ID, "task-1", now)
	warm, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(warm.Assignments) != 0 || !strings.HasPrefix(warm.DisplayID, "p-") {
		t.Fatal("warm task before first push", err)
	}
	idle, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, a.ID, "", now)
	if err != nil || len(idle.Publishers) != 1 || idle.Publishers[0].State != "idle" ||
		idle.Publishers[0].Publisher != warm.DisplayID || idle.Publishers[0].Services != 0 || idle.Publishers[0].Connections != 0 {
		t.Fatal("inventory lost a warm publisher", idle, err)
	}
	for _, change := range []func(*VerifiedPublisher){
		func(p *VerifiedPublisher) { p.ResourceID += "-other" },
		func(p *VerifiedPublisher) { p.RuntimeIdentity += "-other" },
		func(p *VerifiedPublisher) { p.ComputeID = "task-2" },
		func(p *VerifiedPublisher) { p.IntegrationID = b.ID },
		func(p *VerifiedPublisher) {
			p.App = &controlv1.IntegrationAppSelection{Team: warm.Team, Project: r.ProjectKey, Environment: r.Deployment}
		},
		func(p *VerifiedPublisher) { p.PublicKey, _, _ = publisherproof.GenerateKey() },
	} {
		other := proof
		change(&other)
		if _, err := d.RegisterIntegrationPublisher(ctx, other, now); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("accepted changed task identity", err)
		}
	}
	r.Via = a.Name
	invalid := r
	invalid.Configuration.Services = map[string]ProjectServiceConfiguration{
		"web": {Target: "app", Public: new(true), RunAliasParent: "example.test"},
	}
	if _, err := d.ApplyProjectConfiguration(ctx, invalid); !errors.Is(err, ErrProjectConfigurationInvalid) {
		t.Fatal("accepted a per-process alias without a dedicated wildcard", err)
	}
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
	domains, err := d.ListTeamDomains(ctx, r.ActorID, r.TeamID)
	if err != nil || len(domains) != 1 {
		t.Fatal("managed domain", err)
	}
	team, err := controlstatedb.New(d.pool).GetTeamNaming(ctx, r.TeamID)
	if err != nil {
		t.Fatal(err)
	}
	namespace := "production.checkout." + team.ManagedLabel + "." + domains[0].CanonicalDomain
	if saved.Deployments[0].Namespace != namespace {
		t.Fatal("expected the team's managed suffix", saved.Deployments[0].Namespace, namespace)
	}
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
		if run.Hostname != s.Service+"."+namespace || plan.Scope != namespace || len(plan.Identifiers) != 1 ||
			plan.Identifiers[0] != "*."+namespace || plan.ChallengeMethod != "dns-01" {
			t.Fatal("expected the environment wildcard", s.Service, run.Hostname, plan.Identifiers)
		}
		runs = append(runs, run)
	}
	if runs[0].CertificatePlan.CacheKey != runs[1].CertificatePlan.CacheKey {
		t.Fatal("connector-only siblings did not share a certificate")
	}
	other, key := testPublisherProof(t, installation, a.ID, "task-2", now)
	replica, err := d.RegisterIntegrationPublisher(ctx, other, now)
	if err != nil || replica.ID == pub.ID || replica.DisplayID == pub.DisplayID || replica.Assignments[0].GrantID == pub.Assignments[0].GrantID {
		t.Fatal("replica reused publisher identity", err)
	}
	page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, a.ID, "", now)
	if err != nil || len(page.Publishers) != 2 || page.Publishers[0].Services != 2 || page.Publishers[1].Services != 2 {
		t.Fatal("publisher inventory counted bindings as publishers", page, err)
	}
	cursor := encodeDiscoveryCursor(discoveryCursor{Kind: "integration-publishers/v1/" + a.ID, Team: r.TeamID, Actor: r.ActorID, After: page.Publishers[0].Publisher})
	next, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, a.ID, cursor, now)
	if err != nil || len(next.Publishers) != 1 || next.Publishers[0] != page.Publishers[1] {
		t.Fatal("publisher cursor skipped or repeated a process", next, err)
	}
	if _, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, b.ID, cursor, now); !errors.Is(err, ErrDiscoveryCursor) {
		t.Fatal("publisher cursor crossed integrations", err)
	}
	if expired, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, a.ID, "", pub.ExpiresAt); err != nil || len(expired.Publishers) != 0 {
		t.Fatal("expired publishers in inventory", expired, err)
	}
	second := integrationPublisherAccess(t, d, replica, 0, key, now)
	// an exact service selection cannot change the stored assignment's cache boundary.
	second.Scope = PublisherScope{Kind: "service", TeamID: r.TeamID, ServiceID: env.Services[1].ServiceID}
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
	if run, err := prepare(renewed, env.Services[1].ServiceID, "new"); err != nil ||
		run.Hostname != runs[1].Hostname || run.CertificatePlan.CacheKey == runs[1].CertificatePlan.CacheKey {
		t.Fatal("A -> B -> A must retain the address but replace the key", err)
	}
	proof.VerifiedAt = proof.ExpiresAt
	proof.ExpiresAt = proof.VerifiedAt.Add(time.Minute)
	if _, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("expired task resumed", err)
	}
}

// exercise the app and host paths through the pooled runtime after both a
// skipped upgrade and an adjacent upgrade.
func checkAppPublisherScope(t *testing.T, d *Database, now time.Time) {
	ctx := t.Context()
	session, err := createTestControlSession(ctx, d, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	r := selectedProjectRequest(ApplyProjectConfigurationRequest{
		TeamID: session.Identity.Memberships[0].TeamID, ActorID: session.Identity.Identity.ID, ProjectKey: "shop",
		SourceFingerprint: strings.Repeat("b", 64), Now: now, Configuration: ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{
			"web": {Target: "app"}, "admin": {Target: "app"}, "orders": {Protocol: "postgres", Target: "orders.internal:5432"},
		}},
	}, "production")
	installation := VerifiedInstallation{IntegrationSpec: IntegrationSpec{Provider: "host", Compute: "host", Name: "office"},
		TeamID: r.TeamID, ResourceID: "host:office", RuntimeIdentity: "sha256:office", VerifiedAt: now, ApproveBefore: now.Add(time.Hour)}
	office := approveTestInstallation(t, d, r, installation)
	r.Via = office.Name
	push := func() AppliedProjectConfiguration {
		t.Helper()
		saved, err := d.ApplyProjectConfiguration(ctx, r)
		if err != nil {
			t.Fatal("push", r.Deployment, r.Via, r.ExpectedRevision, err)
		}
		r.ExpectedRevision = saved.Revision
		return saved
	}
	production := push()
	// a v24 writer only saved desired_revision. pushing the same environment
	// again should activate its app bindings without creating a new revision.
	if _, err := d.pool.Exec(ctx, `UPDATE control.applied_project_services SET app_revision=NULL
		WHERE deployment_id=$1`, production.Deployments[0].ID); err != nil {
		t.Fatal(err)
	}
	if again := push(); again.Revision != production.Revision || again.AssignmentID != production.AssignmentID {
		t.Fatal("publishing listener ownership changed the environment")
	}
	r.Deployment = "staging"
	staging := push()
	r.Deployment = "production"
	hostProof, hostKey := testPublisherProof(t, installation, office.ID, "host-process", now)
	host, err := d.RegisterIntegrationPublisher(ctx, hostProof, now)
	if err != nil || len(host.Assignments) != 2 {
		t.Fatal("host assignments", err)
	}
	hostAccess := integrationPublisherAccess(t, d, host, 0, hostKey, now)
	hostEnv, err := d.AssignedEnvironment(ctx, hostAccess.Token, now)
	if err != nil || len(hostEnv.Services) != 1 || hostEnv.Services[0].Service != "orders" {
		t.Fatal("host received an app listener", err)
	}
	proof, key := testPublisherProof(t, installation, office.ID, "app-process", now)
	proof.App = &controlv1.IntegrationAppSelection{Team: host.Team, Project: r.ProjectKey, Environment: r.Deployment}
	app, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(app.Assignments) != 1 || app.Assignments[0].ID != production.AssignmentID {
		t.Fatal("app received another environment", err)
	}
	access := integrationPublisherAccess(t, d, app, 0, key, now)
	env, err := d.AssignedEnvironment(ctx, access.Token, now)
	if err != nil || len(env.Services) != 2 || env.Services[0].Service != "admin" || env.Services[1].Service != "web" {
		t.Fatal("app received a configured target", err)
	}
	denied := func(p PublisherAccess, id string) {
		t.Helper()
		if _, err := d.GetServiceForPublisher(ctx, id, p.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("read outside publisher scope", err)
		}
		if _, err := d.PrepareServiceRun(ctx, id, p.PublisherIdentity, "outside", now, ServiceRunRequest{}); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("prepared outside publisher scope", err)
		}
	}
	web := env.Services[1].ServiceID
	denied(hostAccess, web)
	denied(access, hostEnv.Services[0].ServiceID)
	denied(access, staging.Services[0].ServiceID)
	expired := proof
	expired.VerifiedAt, expired.ExpiresAt = app.ExpiresAt, app.ExpiresAt.Add(time.Minute)
	if _, err := d.RegisterIntegrationPublisher(ctx, expired, app.ExpiresAt); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("expired app resumed", err)
	}
	inventory := func(count int) {
		t.Helper()
		page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, office.ID, "", now)
		if err != nil || len(page.Publishers) != 2 {
			t.Fatal("inventory", page, err)
		}
		for _, p := range page.Publishers {
			if p.Publisher == host.DisplayID && p.Services != 2 || p.Publisher == app.DisplayID &&
				(p.Services != count || (p.State == "idle") != (count == 0)) {
				t.Fatal("counted unstarted apps or another process's targets", page)
			}
		}
	}
	inventory(0)
	registerCertificatePlanRelays(t, d, now)
	service, err := d.GetServiceForPublisher(ctx, web, access.PublisherIdentity, now)
	if err != nil {
		t.Fatal("read the app's saved service", err)
	}
	run, err := d.PrepareServiceRun(ctx, web, access.PublisherIdentity, "web", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal("prepare app run", err)
	}
	inventory(1)
	renamed, err := d.RenameDeployment(ctx, r.TeamID, r.ProjectKey, r.Deployment, "stable", r.ActorID, r.ExpectedRevision, now)
	if err != nil || len(renamed.Publishers) != 3 {
		t.Fatal("mixed environment inventory", renamed.Publishers, err)
	}
	for _, p := range renamed.Publishers {
		switch p.Service {
		case "admin":
			if p.Publisher != nil || p.State != "unavailable" {
				t.Fatal("unstarted app reported a publisher", p)
			}
		case "web":
			if p.Publisher == nil || *p.Publisher != app.DisplayID {
				t.Fatal("wrong web publisher", p)
			}
		case "orders":
			if p.Publisher == nil || *p.Publisher != host.DisplayID {
				t.Fatal("wrong database publisher", p)
			}
		}
	}
	r.Deployment, r.ExpectedRevision = "stable", renamed.Revision
	renewed, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(renewed.Assignments) != 1 || renewed.Assignments[0].ID != production.AssignmentID ||
		renewed.Assignments[0].Name != "stable" || renewed.Assignments[0].GrantID != app.Assignments[0].GrantID {
		t.Fatal("rename changed app authority", err)
	}
	if err := d.CloseServiceRun(ctx, web, run.RunID, run.Token, now); err != nil {
		t.Fatal(err)
	}
	inventory(0)
	r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "http://web.internal:8080"}
	push()
	denied(access, web)
	if _, err := d.GetServiceForPublisher(ctx, web, hostAccess.PublisherIdentity, now); err != nil {
		t.Fatal("host did not pick up the changed target", err)
	}
	r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "app"}
	push()
	denied(hostAccess, web)
	r.Via = approveTestInstallation(t, d, r, testInstallation(r, "other", "ecs")).Name
	push()
	r.Via = office.Name
	push()
	if _, err := d.RegisterIntegrationPublisher(ctx, proof, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("old app acquired the replacement assignment", err)
	}
	denied(access, web)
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
	proof, key := testPublisherProof(t, installation, i.ID, "task-1", now)
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(pub.Assignments) != 2 {
		t.Fatal("shared integration lost an environment", err)
	}
	page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, i.ID, "", now)
	if err != nil || len(page.Publishers) != 1 || page.Publishers[0].Publisher != pub.DisplayID ||
		page.Publishers[0].State != "preparing" || page.Publishers[0].Services != 2 || page.Publishers[0].Connections != 0 {
		t.Fatal("one process must count both environments' services", page, err)
	}
	// the same staging/web name in another project is a separate service.
	// it belongs to this process only once renewal picks up the assignment.
	otherProject := r
	otherProject.ProjectKey, otherProject.ProjectLabel, otherProject.ExpectedRevision = "store", "store", 0
	otherProject.SourceFingerprint = strings.Repeat("b", 64)
	store, err := d.ApplyProjectConfiguration(ctx, otherProject)
	if err != nil {
		t.Fatal(err)
	}
	page, err = d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, i.ID, "", now)
	if err != nil || len(page.Publishers) != 1 || page.Publishers[0].Services != 2 {
		t.Fatal("counted an assignment before the publisher received it", page, err)
	}
	renewed, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || renewed.ID != pub.ID || len(renewed.Assignments) != 3 {
		t.Fatal("publisher did not pick up the second project", err)
	}
	page, err = d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, i.ID, "", now)
	if err != nil || len(page.Publishers) != 1 || page.Publishers[0].Publisher != pub.DisplayID || page.Publishers[0].Services != 3 {
		t.Fatal("inventory must count all three services on one publisher", page, err)
	}
	registerCertificatePlanRelays(t, d, now)
	var plans []CertificatePlan
	for idx, saved := range []AppliedProjectConfiguration{production, staging, store} {
		access := integrationPublisherAccess(t, d, renewed, idx, key, now)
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
		run, err := d.PrepareServiceRun(ctx, own, access.PublisherIdentity, "run", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
		if err != nil {
			t.Fatal("independent service run", err)
		}
		plan := run.CertificatePlan
		if run.Hostname != "web."+saved.Deployments[0].Namespace || !slices.Equal(plan.Identifiers, []string{"*." + saved.Deployments[0].Namespace}) {
			t.Fatal("wrong environment certificate", run.Hostname, plan)
		}
		for _, previous := range plans {
			if previous.CacheKey == plan.CacheKey || previous.Scope == plan.Scope {
				t.Fatal("shared integration crossed project or environment boundaries")
			}
		}
		plans = append(plans, plan)
	}
	// an older serving process can still mint an exact grant. the shared
	// database permission function must reject it on assigned services.
	service, err := d.GetService(ctx, production.Services[0].ServiceID, r.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	unrelated := historicalExactHTTPPublisher(t, d, r, service.ID)
	if _, err := d.PrepareServiceRun(ctx, service.ID, unrelated, "unrelated", now, ServiceRunRequest{Metadata: service.ServiceMetadata}); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("unrelated exact grant bypassed integration assignment", err)
	}
	// one run loses its serving lease before the process needs to renew.
	// until the expiration worker closes it, it still has a prepared row.
	if _, err := d.pool.Exec(ctx, `UPDATE control.service_runs SET serving_until=serving_observed_at+interval '1 second'
		WHERE service_id=$1 AND publisher_identity_id=$2`, service.ID, pub.ID); err != nil {
		t.Fatal(err)
	}
	page, err = d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, i.ID, "", now.Add(2*time.Second))
	if err != nil || len(page.Publishers) != 1 || page.Publishers[0].State != "unavailable" || page.Publishers[0].Services != 3 {
		t.Fatal("stale run hidden by a current process lease", page, err)
	}
}

func TestIntegrationAssignedNamespaceReservesProjectLabel(t *testing.T) {
	d, now, owner, team := newAuthorityTeam(t)
	ctx := t.Context()
	r := selectedProjectRequest(ApplyProjectConfigurationRequest{
		TeamID: team.ID, ActorID: owner, ProjectKey: "checkout", SourceFingerprint: strings.Repeat("a", 64),
		Configuration: ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{}}, Now: now,
	}, "production")
	r.Via = approveTestInstallation(t, d, r, testInstallation(r, "primary", "ecs")).Name
	if _, err := d.ApplyProjectConfiguration(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTeamInvitation(ctx, authorityInvitationRequest(owner, team.ID, "checkout", now), now); !errors.Is(err, ErrAuthorityConflict) {
		t.Fatal("invitation took an empty environment's namespace", err)
	}
	if _, err := d.CreateTeamInvitation(ctx, authorityInvitationRequest(owner, team.ID, "alice", now), now); err != nil {
		t.Fatal(err)
	}
	r.ProjectKey, r.SourceFingerprint = "alice", strings.Repeat("b", 64)
	if _, err := d.ApplyProjectConfiguration(ctx, r); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("environment took an invited member's namespace", err)
	}
}

func TestIntegrationAssignmentCertificateRecovery(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "assignment_certificates")
	ctx := t.Context()
	r := selectedProjectRequest(appliedProjectRequest(t, d, now), "production")
	installation := testInstallation(r, "primary", "ecs")
	primary := approveTestInstallation(t, d, r, installation)
	other := approveTestInstallation(t, d, r, testInstallation(r, "secondary", "ecs"))
	custom := deploymentCustomDomain(t, d, r, now)
	r.ProjectLabel = "checkout"
	const namespace = "production.checkout.custom.example.test"
	r.Configuration.Services["api"] = ProjectServiceConfiguration{DomainID: custom.ID, Target: "http://api.internal:8080", Public: new(true)}
	r.Configuration.Services["orders"] = ProjectServiceConfiguration{DomainID: custom.ID, Protocol: "postgres", Target: "db.internal:5432"}
	r.Configuration.Services["exact"] = ProjectServiceConfiguration{DomainID: custom.ID, Hostname: namespace, Target: "http://site.internal:8080"}
	r = selectedProjectRequest(r, r.Deployment)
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
	collision := r
	collision.Configuration.Services = map[string]ProjectServiceConfiguration{
		"orders": r.Configuration.Services["orders"],
		"site":   {DomainID: custom.ID, Hostname: "127-orders." + namespace, Target: "http://site.internal:8080", Public: new(true)},
	}
	if _, err := d.ApplyProjectConfiguration(ctx, selectedProjectRequest(collision, r.Deployment)); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("an explicit public hostname captured the private database connector name", err)
	}
	var endpoints int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.service_endpoints WHERE hostname=$1`, "127-orders."+namespace).Scan(&endpoints); err != nil || endpoints != 0 {
		t.Fatal("connector hostname created an ingress endpoint", err)
	}
	register := func(task string) PublisherAccess {
		t.Helper()
		proof, key := testPublisherProof(t, installation, primary.ID, task, now)
		pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
		if err != nil {
			t.Fatal(err)
		}
		return integrationPublisherAccess(t, d, pub, 0, key, now)
	}
	start := func(access PublisherAccess, name string) (ServiceRunPreparation, ServiceRunState) {
		t.Helper()
		var id string
		for _, s := range saved.Services {
			if s.Service == name {
				id = s.ServiceID
			}
		}
		service, err := d.GetServiceForPublisher(ctx, id, access.PublisherIdentity, now)
		if err != nil {
			t.Fatal(err)
		}
		prep, err := d.PrepareServiceRun(ctx, service.ID, access.PublisherIdentity, name, now, ServiceRunRequest{Metadata: service.ServiceMetadata})
		if err != nil {
			t.Fatal(err)
		}
		run, err := d.StartServiceRun(ctx, service.ID, prep.RunID, prep.RunNumber, access.PublisherIdentity, now)
		if err != nil {
			t.Fatal(err)
		}
		return prep, run
	}
	a, first := start(register("task-1"), "api")
	replacement := register("task-2")
	b, second := start(replacement, "api")
	if a.Hostname != "api."+namespace || !slices.Equal(a.CertificatePlan.Identifiers, []string{"*." + namespace}) ||
		a.PublisherIdentityID == b.PublisherIdentityID || a.CertificatePlan.CacheKey != b.CertificatePlan.CacheKey {
		t.Fatal("replicas need independent identities and one certificate plan")
	}
	sibling, orders := start(replacement, "orders")
	if sibling.Hostname != "orders."+namespace || sibling.CertificatePlan.CacheKey != a.CertificatePlan.CacheKey {
		t.Fatal("private database did not share its public sibling's wildcard")
	}
	exact, bare := start(replacement, "exact")
	if !slices.Equal(exact.CertificatePlan.Identifiers, []string{namespace}) || exact.CertificatePlan.CacheKey == a.CertificatePlan.CacheKey {
		t.Fatal("explicit bare hostname did not receive an independent exact certificate")
	}
	managed, web := start(replacement, "web")
	if managed.Hostname != "web."+saved.Deployments[0].Namespace || managed.CertificatePlan.CacheKey == a.CertificatePlan.CacheKey {
		t.Fatal("custom and managed domains shared a certificate")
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
	if err := install(orders); err != nil {
		t.Fatal("sibling could not install the environment certificate", err)
	}
	for _, run := range []ServiceRunState{bare, web} {
		if err := install(run); !errors.Is(err, ErrCertificateIssuanceInvalid) {
			t.Fatal("installed a wildcard outside its approved scope", err)
		}
	}
	pending := createPlanIssuanceWork(t, d, now, first, a.CertificatePlan, false, nil)
	if err := d.CloseServiceRun(ctx, first.ServiceID, first.RunID, first.Token, now); err != nil {
		t.Fatal(err)
	}
	page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, primary.ID, "", now)
	if err != nil || len(page.Publishers) != 2 {
		t.Fatal("missing publisher with a current lease", page, err)
	}
	states := []string{string(page.Publishers[0].State), string(page.Publishers[1].State)}
	if !(states[0] == "unavailable" && states[1] == "preparing" || states[1] == "unavailable" && states[0] == "preparing") {
		t.Fatal("stopped run reported as a new publication", states)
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
	c, third := start(register("task-3"), "api")
	if back.Services[0].ServiceID != first.ServiceID || c.Hostname != a.Hostname || c.CertificatePlan.CacheKey == a.CertificatePlan.CacheKey {
		t.Fatal("reassignment must preserve the service but replace certificate ownership")
	}
	if err := install(third); !errors.Is(err, ErrCertificateIssuanceInvalid) {
		t.Fatal("new assignment inherited the previous installation", err)
	}
	if _, err := d.GetServiceCertificateIssuance(ctx, third.ServiceID, third.RunID, third.Token, issued.ID, now); !errors.Is(err, ErrCertificateIssuanceNotFound) {
		t.Fatal("previous order visible after reassignment", err)
	}
	renamed, err := d.RenameDeploymentNamespace(ctx, RenameDeploymentNamespaceRequest{
		TeamID: r.TeamID, ActorID: r.ActorID, ProjectKey: r.ProjectKey, Deployment: r.Deployment, NamespaceLabel: "live",
		ExpectedRevision: back.Revision, IdempotencyKey: "move", Now: now,
	})
	if err != nil {
		t.Fatal("rename across domains", err)
	}
	for _, s := range renamed.Services {
		if s.Service == "exact" && s.Hostname != namespace || s.Service != "exact" && !strings.HasPrefix(s.Hostname, s.Service+".live.checkout.") {
			t.Fatal("rename must move only automatic names across both domains", s)
		}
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

	proof, _ := testPublisherProof(t, installation, i.ID, "task-1", now)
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
	proof.Renewal = true
	proof.VerifiedAt = pub.ExpiresAt.Add(-100 * time.Millisecond)
	proof.ExpiresAt = proof.VerifiedAt.Add(2 * time.Minute)
	renewed := make(chan error, 1)
	workers.Go(func() { _, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt); renewed <- err })
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), renewed)
	sibling, _ := testPublisherProof(t, installation, i.ID, "task-2", now)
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

func checkTaskPublisher(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, demand *PublisherDemand, now time.Time) PublisherAccess {
	t.Helper()
	ctx := t.Context()
	var id string
	if err := d.pool.QueryRow(ctx, `SELECT integration_id FROM control.integration_assignments WHERE id=$1`, demand.AssignmentID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	proof, key := testPublisherProof(t, testInstallation(r, r.Via, "ecs"), id, "task-1", now)
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(pub.Assignments) != 1 || pub.Assignments[0].ID != demand.AssignmentID {
		t.Fatal("task registration", err)
	}
	access := integrationPublisherAccess(t, d, pub, 0, key, now)
	proof.VerifiedAt = now.Add(15 * time.Second)
	proof.ExpiresAt = proof.VerifiedAt.Add(2 * time.Minute)
	renewed, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt)
	if err != nil || renewed.Assignments[0] != pub.Assignments[0] || !renewed.ExpiresAt.Equal(proof.ExpiresAt) {
		t.Fatal("task renewal", err)
	}
	return access
}

func TestIntegrationColdStartOwnership(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "cold_demand")
	r, saved, subject := testOnDemandEnvironment(t, d, now, "tunnels.example.test")
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	service := saved.Services[0].ServiceID
	integrations, err := d.ListIntegrations(ctx, r.TeamID, r.ActorID, "", now)
	if err != nil || len(integrations.Integrations) != 1 {
		t.Fatal("missing on-demand integration", err)
	}
	integrationID := integrations.Integrations[0].ID
	inventory := func(at time.Time, want string, services int) {
		t.Helper()
		page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, integrationID, "", at)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if len(page.Publishers) != 0 {
				t.Fatal("inactive task reported as a publisher", page)
			}
			return
		}
		if len(page.Publishers) != 1 || string(page.Publishers[0].State) != want || page.Publishers[0].Services != services {
			t.Fatal("unexpected task inventory", page, want, services)
		}
	}
	inventory(now, "", 0)
	if status, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, r.Deployment); err != nil ||
		status.Compute != "ecs" || status.Region != "us-west-2" || len(status.Publishers) != 2 || status.Publishers[0].State != "idle" || status.Publishers[1].Publisher != nil {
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
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.publisher_activations`).Scan(&n); err != nil || n != 0 {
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
	var first, launch *PublisherDemand
	for range requests {
		err := awaitIntegrationResult(t, ctx, results)
		var demand *PublisherDemand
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
	inventory(now, "", 0)
	access := checkTaskPublisher(t, d, r, launch, now)
	inventory(now, "preparing", 2)
	if env, err := d.AssignedEnvironment(ctx, access.Token, now); err != nil || len(env.Services) != 2 {
		t.Fatal("concurrent service demand lost", err)
	}
	expiry := now.Add(3 * time.Minute)
	inventory(expiry, "", 0)
	if _, err := d.AssignedEnvironment(ctx, access.Token, expiry); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("expired task retained access", err)
	}
	next := func(at time.Time) *PublisherDemand {
		t.Helper()
		_, err := d.SelectVisitorServiceRun(ctx, service, subject, at)
		var demand *PublisherDemand
		if !errors.As(err, &demand) {
			t.Fatal(err)
		}
		return demand
	}
	second := next(now.Add(time.Minute))
	if second.ActivationID == first.ActivationID || second.LauncherARN == "" {
		t.Fatal("missing retry after lost response")
	}
	if retry := next(second.LaunchBefore.Add(-time.Second)); retry.ActivationID != second.ActivationID ||
		retry.AssignmentID != second.AssignmentID || !retry.LaunchBefore.Equal(second.LaunchBefore) ||
		retry.Region != second.Region || retry.LauncherARN != "" {
		t.Fatal("recovery changed launch instruction", retry, second)
	}
	if third := next(second.LaunchBefore); third.ActivationID == second.ActivationID || third.LauncherARN == "" {
		t.Fatal("activation deadline did not release the slot")
	}
}

func TestIntegrationActivationAfterPublisherLoss(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "lost_publisher")
	ctx := t.Context()
	r, saved, subject := testOnDemandEnvironment(t, d, now, "tunnels.example.test")
	relays := registerCertificatePlanRelays(t, d, now)
	service := saved.Services[0].ServiceID
	var first *PublisherDemand
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, now); !errors.As(err, &first) || first.LauncherARN == "" {
		t.Fatal("missing initial dispatch", err)
	}
	access := checkTaskPublisher(t, d, r, first, now)
	run := startDeploymentServiceRun(t, deploymentPublicationFixture{d: d, now: now}, access, service, "before-loss")
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, now); !errors.Is(err, ErrPublisherStarting) {
		t.Fatal("initial preparation requested another launch", err)
	}
	readyDeploymentServiceRun(t, d, run, relays, now)
	// the dispatch window has ended but the run lease is still valid.
	at := first.LaunchBefore
	disconnect := func(index int) {
		t.Helper()
		slot := run.run.Connections[index]
		if _, err := d.DisconnectServicePublisherConnection(ctx, slot.PublisherConnectionID, run.run.RunID, run.run.RunNumber,
			slot.Revision, relays[slot.RelayServiceID].RelayLeaseIdentity, at, true); err != nil {
			t.Fatal(err)
		}
	}
	disconnect(0)
	if selected, err := d.SelectVisitorServiceRun(ctx, service, subject, at); err != nil || selected.ServiceRunID != run.run.RunID {
		t.Fatal("did not reuse surviving connection", err)
	}
	disconnect(1)
	var next *PublisherDemand
	if _, err := d.SelectVisitorServiceRun(ctx, service, subject, at); !errors.As(err, &next) ||
		next.LauncherARN == "" || next.ActivationID == first.ActivationID {
		t.Fatal("disconnected publisher delayed activation until lease expiry", err)
	}
}
