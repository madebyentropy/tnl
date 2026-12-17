package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func appliedProjectRequest(t *testing.T, d *Database, now time.Time) ApplyProjectConfigurationRequest {
	t.Helper()
	r := oidcRouteRequest(t, d, now)
	return ApplyProjectConfigurationRequest{Deployment: "local", ServiceDeclarations: map[string]string{"web": "http"}, TeamID: r.TeamID, ActorID: r.ActingIdentityID, ProjectKey: "example", SourceFingerprint: strings.Repeat("a", 64), Configuration: ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{"web": {Target: "http://localhost:3000"}}}, Now: now}
}

// fixture builders keep logical protocols explicit while reusing target and
// provider setup. this does not select or discard any binding from the input.
func selectedProjectRequest(r ApplyProjectConfigurationRequest, deployment string) ApplyProjectConfigurationRequest {
	r.Deployment = deployment
	if deployment == "local" {
		r.Configuration.Settings = nil
	} else {
		settings := DeploymentSettings{}
		if r.Configuration.Settings != nil {
			settings = *r.Configuration.Settings
		}
		r.Configuration.Settings = &settings
	}
	r.ServiceDeclarations = map[string]string{}
	for name, service := range r.Configuration.Services {
		protocol := service.Protocol
		if protocol == "" {
			protocol = "http"
		}
		r.ServiceDeclarations[name] = protocol
	}
	r.Configuration.Workloads = maps.Clone(r.Configuration.Workloads)
	for name, policy := range r.Configuration.Workloads {
		policy.Deployment = deployment
		r.Configuration.Workloads[name] = policy
	}
	return r
}

func projectServiceSelection(r ApplyProjectConfigurationRequest, deployment string, names ...string) ApplyProjectConfigurationRequest {
	r = selectedProjectRequest(r, deployment)
	services := map[string]ProjectServiceConfiguration{}
	for _, name := range names {
		services[name] = r.Configuration.Services[name]
	}
	r.Configuration.Services = services
	if deployment != "local" {
		r.Configuration.OAuth, r.Configuration.Webhooks = false, nil
	}
	return r
}

func TestIntegrationAppliedProjectConcurrencyRollbackAndSource(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "applied_concurrency")
	r := appliedProjectRequest(t, d, now)
	r.Configuration.Settings = &DeploymentSettings{}
	r.Configuration.Services["web"] = ProjectServiceConfiguration{Target: "http://localhost:3000"}
	r = selectedProjectRequest(r, "production")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	workers := newIntegrationWorkers(t, cancel)
	type outcome struct {
		value AppliedProjectConfiguration
		err   error
	}
	done := make(chan outcome, 8)
	for range 8 {
		workers.Go(func() { v, err := d.ApplyProjectConfiguration(ctx, r); done <- outcome{v, err} })
	}
	var original AppliedProjectConfiguration
	for range 8 {
		v := awaitIntegrationResult(t, ctx, done)
		if v.err != nil || v.value.Revision != 1 || len(v.value.Services) != 1 {
			t.Fatalf("concurrent retry: %#v %v", v.value, v.err)
		}
		if original.Revision != 0 && original.Services[0].ServiceID != v.value.Services[0].ServiceID {
			t.Fatal("retry created another resource")
		}
		original = v.value
	}
	if original.Services[0].Kind != "service" {
		t.Fatal("HTTP without an explicit public binding became public")
	}
	for index := range 2 {
		workers.Go(func() {
			c := r
			c.ExpectedRevision = 1
			c.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"web": {Target: fmt.Sprintf("http://localhost:%d", 4000+index)}}}
			v, e := d.ApplyProjectConfiguration(ctx, c)
			done <- outcome{v, e}
		})
	}
	winners, conflicts := 0, 0
	for range 2 {
		v := awaitIntegrationResult(t, ctx, done)
		if v.err == nil {
			winners++
		} else if errors.Is(v.err, ErrProjectConfigurationStale) {
			conflicts++
		} else {
			t.Fatal(v.err)
		}
	}
	if winners != 1 || conflicts != 1 {
		t.Fatalf("optimistic concurrency winners=%d conflicts=%d", winners, conflicts)
	}
	current, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, "production")
	if err != nil {
		t.Fatal(err)
	}
	otherSource := r
	otherSource.SourceFingerprint = strings.Repeat("b", 64)
	otherSource.ExpectedRevision = current.Revision
	if _, err = d.ApplyProjectConfiguration(ctx, otherSource); !errors.Is(err, ErrProjectSourceConflict) {
		t.Fatalf("source collision: %v", err)
	}
	bad := r
	bad.ExpectedRevision = current.Revision
	bad.Configuration = current.Configuration
	bad.Configuration.Services["a-new"] = ProjectServiceConfiguration{Target: "http://localhost:7000"}
	bad.Configuration.Services["z-conflict"] = ProjectServiceConfiguration{Name: "web", Target: "http://localhost:8000"}
	bad = selectedProjectRequest(bad, "production")
	if _, err = d.ApplyProjectConfiguration(ctx, bad); !errors.Is(err, ErrServiceConflict) {
		t.Fatalf("expected atomic name conflict: %v", err)
	}
	after, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, "production")
	if err != nil {
		t.Fatal(err)
	}
	if after.Revision != current.Revision || after.ConfigurationHash != current.ConfigurationHash || len(after.Services) != 1 {
		t.Fatalf("failed apply committed desired state: %#v", after)
	}
	var count int
	if err = d.pool.QueryRow(ctx, `SELECT count(*) FROM control.services WHERE team_id=$1 AND deleted_at IS NULL`, r.TeamID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("failed apply leaked services: %d %v", count, err)
	}
	var sealed []byte
	if err = d.pool.QueryRow(ctx, `SELECT configuration_ciphertext FROM control.applied_projects WHERE team_id=$1 AND project_key=$2`, r.TeamID, r.ProjectKey).Scan(&sealed); err != nil || bytes.Contains(sealed, []byte("localhost")) {
		t.Fatal("target was not encrypted", err)
	}
	// a local public declaration is metadata only and cannot merge worktree previews.
	deferred := r
	deferred.ExpectedRevision = after.Revision
	deferred.Deployment = "local"
	deferred.ServiceDeclarations = map[string]string{"web": "http", "preview": "http"}
	deferred.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{"preview": {Target: "http://localhost:9000", Public: new(true)}}}
	status, err := d.ApplyProjectConfiguration(ctx, deferred)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range status.Services {
		if s.Service == "preview" && (s.Kind != "local" || s.ServiceID != "") {
			t.Fatalf("local public declaration allocated a shared service: %#v", s)
		}
	}
}

type enrolledDeploymentReplica struct {
	member      DeploymentPublisherIdentity
	private     publisherproof.PrivateKey
	lease       DeploymentPublisherLease
	assignments DeploymentPublisherAssignments
}

func enrollAppliedDeployment(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, e DeploymentPublisherEnrollment, now time.Time) enrolledDeploymentReplica {
	t.Helper()
	public, key, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m, err := d.RedeemDeploymentPublisherEnrollment(t.Context(), e.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := d.RedeemDeploymentPublisherEnrollment(t.Context(), e.Key, public, now)
	if err != nil || retry != m {
		t.Fatal("same key redemption changed member", err)
	}
	assertion, err := publisherproof.Sign(m.PublisherIdentityID, m.KeyID, m.DeploymentID, "https://control.example/v1/deployment-runtime/lease", key, now)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := d.AcquireDeploymentPublisherLease(t.Context(), m.PublisherIdentityID, m.DeploymentID, assertion, "https://control.example/v1/deployment-runtime/lease", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.AcquireDeploymentPublisherLease(t.Context(), m.PublisherIdentityID, m.DeploymentID, assertion, "https://control.example/v1/deployment-runtime/lease", now); !errors.Is(err, ErrDeploymentPublisher) {
		t.Fatalf("deployment assertion replay: %v", err)
	}
	assignments, err := d.GetDeploymentPublisherAssignments(t.Context(), lease.AccessToken, now)
	if err != nil {
		t.Fatal(err)
	}
	return enrolledDeploymentReplica{m, key, lease, assignments}
}

func deploymentAssignmentAccess(t *testing.T, d *Database, replica enrolledDeploymentReplica, a DeploymentPublisherServiceAssignment, now time.Time) PublisherAccess {
	t.Helper()
	assertion, err := publisherproof.Sign(replica.member.PublisherIdentityID, replica.member.KeyID, a.GrantID, publisherTestAudience, replica.private, now)
	if err != nil {
		t.Fatal(err)
	}
	access, err := d.ExchangePublisherAssertion(t.Context(), replica.member.PublisherIdentityID, a.GrantID, publisherTestAudience, assertion, "", now)
	if err != nil {
		t.Fatal(err)
	}
	return access
}

func TestIntegrationAppliedProjectDeploymentAssignmentsRunsAndRevocation(t *testing.T) {
	d, now, _, leases := newPublishRunPrerequisites(t)
	d.managedURLMode = naming.ManagedURLModeSimple
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"web":   {Name: "production", Target: "http://app.internal:3000", HTTP: &config.HTTPService{Access: &config.Access{Mode: "restricted", IP: []string{"192.0.2.0/24"}}}, Access: &ProjectServiceAccess{Team: true}},
		"db":    {Protocol: "postgres", Target: "db.internal:5432", Access: &ProjectServiceAccess{Team: true}},
		"stage": {Target: "http://staging.internal:3000"},
	}}
	host := pairPublicationHost(t, d, &r)
	stageRequest := projectServiceSelection(r, "staging", "stage")
	stageApplied, err := d.PushEnvironment(t.Context(), stageRequest)
	if err != nil {
		t.Fatal(err)
	}
	r = projectServiceSelection(r, "production", "web", "db")
	r.ExpectedRevision = stageApplied.Revision
	status, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	a, production := host.assigned(t, d, r, false)
	proof, key := testPublisherProof(t, host.installation, host.integration.ID, "second", now)
	process, err := d.RegisterIntegrationPublisher(t.Context(), proof, now)
	if err != nil || len(process.Assignments) != 2 || process.Assignments[0].Name != "production" || process.Assignments[1].Name != "staging" {
		t.Fatal("shared publisher did not receive both environments", err)
	}
	b := integrationPublisherAccess(t, d, process, 0, key, now)
	stage := integrationPublisherAccess(t, d, process, 1, key, now)
	if a.ID == b.ID || a.KeyID == b.KeyID || a.GrantID == b.GrantID {
		t.Fatal("replicas share a signed identity")
	}
	staging, err := d.AssignedEnvironment(t.Context(), stage.Token, now)
	if err != nil || stage.GrantID == b.GrantID || len(staging.Services) != 1 || staging.Services[0].Service != "stage" || len(production.Services) != 2 {
		t.Fatal("environment assignment leaked another environment's target", err)
	}
	if _, err = d.GetServiceForPublisher(t.Context(), staging.Services[0].ServiceID, b.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("production grant authorized staging on the same publisher", err)
	}
	var serviceRuns []ServiceRunState
	for _, access := range []PublisherAccess{a, b} {
		env, err := d.AssignedEnvironment(t.Context(), access.Token, now)
		if err != nil || env.AssignmentID != production.AssignmentID || len(env.Services) != 2 {
			t.Fatal("missing production services", err)
		}
		for _, assignment := range env.Services {
			if assignment.GrantID != access.GrantID {
				t.Fatal("assignment returned a different grant")
			}
			trust, err := appliedServiceTargetTrust(assignment.Configuration.TargetTLS)
			if err != nil {
				t.Fatal(err)
			}
			metadata := ServiceMetadata{Protocol: assignment.Configuration.Protocol, TLS: trust, PublisherPool: true, TrustRevision: assignment.TrustRevision}
			prepared, err := d.PrepareServiceRun(t.Context(), assignment.ServiceID, access.PublisherIdentity, "deployment", now, ServiceRunRequest{Metadata: metadata})
			if err != nil {
				t.Fatal(err)
			}
			run, err := d.StartServiceRun(t.Context(), assignment.ServiceID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, now)
			if err != nil {
				t.Fatal(err)
			}
			serviceRuns = append(serviceRuns, run)
			installPrivateTestCertificate(t, d, prepared, run, now)
			for _, slot := range run.Connections {
				lease := leases[slot.RelayServiceID].RelayLeaseIdentity
				if _, err = d.ClaimServicePublisherConnection(t.Context(), slot.PublisherConnectionID, assignment.ServiceID, run.RunID, run.RunNumber, slot.Revision, slot.Credential, netip.MustParseAddr("127.0.0.1"), lease, now); err != nil {
					t.Fatal(err)
				}
				if _, err = d.ReadyServicePublisherConnection(t.Context(), slot.PublisherConnectionID, run.RunID, run.RunNumber, slot.Revision, lease, now); err != nil {
					t.Fatal(err)
				}
			}
			if state, err := d.HeartbeatServiceRun(t.Context(), run.ServiceID, run.RunID, run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil || state.State != "ready" {
				t.Fatalf("deployment service run not ready: %+v %v", state, err)
			}
		}
	}
	if len(serviceRuns) != 4 || serviceRuns[0].Connections[0].PublisherConnectionID == serviceRuns[2].Connections[0].PublisherConnectionID || serviceRuns[0].RunID == serviceRuns[2].RunID {
		t.Fatal("private replicas share run identity or publisher assignment")
	}
	status, err = d.GetProjectConfiguration(t.Context(), r.TeamID, r.ProjectKey, r.ActorID, "production")
	if err != nil {
		t.Fatal(err)
	}
	scope := DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}
	if len(status.Publishers) != 4 {
		t.Fatal("expected two publishers per production service", status.Publishers)
	}
	ready := map[string]int{}
	for _, observation := range status.Publishers {
		if observation.Publisher == nil || observation.State != "ready" {
			t.Fatal("ready run missing from status", observation)
		}
		ready[observation.Service]++
	}
	if ready["web"] != 2 || ready["db"] != 2 {
		t.Fatal("production status borrowed staging publishers", ready)
	}
	if err = d.RevokePublisherIdentity(t.Context(), r.TeamID, a.ID, r.ActorID, now); err != nil {
		t.Fatal("admin publisher revocation", err)
	}
	if _, err = d.AssignedEnvironment(t.Context(), a.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("revoked replica retained assignment", err)
	}
	if _, err = d.HeartbeatServiceRun(t.Context(), serviceRuns[0].ServiceID, serviceRuns[0].RunID, serviceRuns[0].Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64, ActiveStreams: 0}); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("revoked replica retained private run", err)
	}
	if _, err = d.HeartbeatServiceRun(t.Context(), serviceRuns[1].ServiceID, serviceRuns[1].RunID, serviceRuns[1].Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64, ActiveStreams: 0}); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("revoked replica retained service HTTP run", err)
	}
	if state, err := d.HeartbeatServiceRun(t.Context(), serviceRuns[2].ServiceID, serviceRuns[2].RunID, serviceRuns[2].Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64, ActiveStreams: 0}); err != nil || state.State != "ready" {
		t.Fatal("revoking one replica disturbed its peer private run", err)
	}
	if state, err := d.HeartbeatServiceRun(t.Context(), serviceRuns[3].ServiceID, serviceRuns[3].RunID, serviceRuns[3].Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64, ActiveStreams: 0}); err != nil || state.State != "ready" {
		t.Fatal("revoking one replica disturbed its peer HTTP run", err)
	}
	// a trust change closes the affected runs without replacing the assignment.
	r.ExpectedRevision = status.Revision
	r.Configuration.Settings = &DeploymentSettings{Description: "updated production deployment"}
	db := r.Configuration.Services["db"]
	digest := sha256.Sum256([]byte("tnl-target-tls/v1\x00database.internal\x00"))
	db.TargetTLS = &ProjectTargetTLS{Hostname: "database.internal", Digest: hex.EncodeToString(digest[:])}
	r.Configuration.Services["db"] = db
	updated, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	newAssignments, err := d.AssignedEnvironment(t.Context(), b.Token, now)
	if err != nil || newAssignments.AssignmentID != production.AssignmentID || newAssignments.Revision <= production.Revision ||
		len(newAssignments.Services) != 2 || newAssignments.Services[0].ServiceID != serviceRuns[0].ServiceID ||
		newAssignments.Services[0].GrantID != b.GrantID || newAssignments.Services[0].TrustRevision != 2 {
		t.Fatal("trust edit did not advance the same binding", err)
	}
	for _, run := range serviceRuns {
		if run.ServiceID != serviceRuns[0].ServiceID {
			continue
		}
		if _, err = d.HeartbeatServiceRun(t.Context(), run.ServiceID, run.RunID, run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64, ActiveStreams: 0}); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("old private run survived trust change", err)
		}
	}
	if _, err = d.PrepareServiceRun(t.Context(), serviceRuns[0].ServiceID, b.PublisherIdentity, "stale", now,
		ServiceRunRequest{Metadata: ServiceMetadata{Protocol: "postgres", PublisherPool: true, TrustRevision: 1}}); err == nil {
		t.Fatal("old private metadata survived replacement")
	}
	if state, err := d.HeartbeatServiceRun(t.Context(), serviceRuns[3].ServiceID, serviceRuns[3].RunID, serviceRuns[3].Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil || state.State != "ready" {
		t.Fatal("trust change disturbed the HTTP sibling", err)
	}
	page, err := d.ListServiceAudit(t.Context(), r.TeamID, r.ActorID, ServiceAuditFilter{ServiceID: serviceRuns[0].ServiceID, Limit: 256}, now)
	if err != nil {
		t.Fatal(err)
	}
	started, revoked, described := false, false, false
	for _, event := range page.Events {
		switch event.EventType {
		case "run.start":
			started = started || event.PublisherIdentityID == a.ID && event.ActorIdentityID == ""
		case "publisher.revoke":
			revoked = revoked || event.PublisherIdentityID == a.ID && event.ActorIdentityID == r.ActorID
		case "deployment.update":
			if event.PublisherIdentityID == "" && event.ActorIdentityID == r.ActorID && event.ConfigurationRevision == updated.Revision {
				described = true
			}
		}
	}
	if !started || !revoked || !described {
		t.Fatalf("missing deployment audit facts: started=%t revoked=%t description=%t", started, revoked, described)
	}
	stageRun := startDeploymentServiceRun(t, deploymentPublicationFixture{d: d, now: now}, stage, staging.Services[0].ServiceID, "stage")
	readyDeploymentServiceRun(t, d, stageRun, leases, now)
	productionDeployment, err := d.GetDeployment(t.Context(), scope, "production")
	if err != nil {
		t.Fatal(err)
	}
	if err = d.DeleteDeployment(t.Context(), scope, "production", productionDeployment.Revision, now); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AssignedEnvironment(t.Context(), b.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("removed deployment retained assignments", err)
	}
	for _, access := range []PublisherAccess{a, b} {
		if _, err = d.AuthenticatePublisherAccess(t.Context(), access.Token, "", now); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("removed deployment retained native grants", err)
		}
	}
	if _, err = d.AssignedEnvironment(t.Context(), stage.Token, now); err != nil {
		t.Fatal("removing production disturbed staging", err)
	}
	if err = d.RevokePublisherIdentity(t.Context(), r.TeamID, stage.ID, r.ActorID, now); err != nil {
		t.Fatal("general admin identity revocation", err)
	}
	if _, err = d.AssignedEnvironment(t.Context(), stage.Token, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("general admin revoke retained deployment access", err)
	}
	stageAudit, err := d.ListServiceAudit(t.Context(), r.TeamID, r.ActorID, ServiceAuditFilter{ServiceID: staging.Services[0].ServiceID, Limit: 256}, now)
	if err != nil {
		t.Fatal(err)
	}
	generalRevoked := false
	for _, event := range stageAudit.Events {
		if event.EventType == "publisher.revoke" && event.PublisherIdentityID == stage.ID && event.ActorIdentityID == r.ActorID {
			generalRevoked = true
		}
	}
	if !generalRevoked {
		t.Fatal("general admin revoke omitted deployment audit fact")
	}
}

func TestIntegrationAppliedProjectDeploymentReassignmentKeepsSavedService(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "applied_move")
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"api": {Target: "https://api.internal:8443", Access: &ProjectServiceAccess{Team: true}}}}
	digest := sha256.Sum256([]byte("tnl-target-tls/v1\x00api.internal\x00"))
	service := r.Configuration.Services["api"]
	service.TargetTLS = &ProjectTargetTLS{Hostname: "api.internal", Digest: hex.EncodeToString(digest[:])}
	r.Configuration.Services["api"] = service
	host := pairPublicationHost(t, d, &r)
	stageRequest := projectServiceSelection(r, "staging")
	stageApplied, err := d.PushEnvironment(t.Context(), stageRequest)
	if err != nil {
		t.Fatal(err)
	}
	r = projectServiceSelection(r, "production", "api")
	r.ExpectedRevision = stageApplied.Revision
	initial, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	old := host.access(t, d, r, false)
	current, empty := host.assigned(t, d, stageRequest, false)
	if len(empty.Services) != 0 || empty.AssignmentID != stageApplied.AssignmentID {
		t.Fatal("empty environment exposed a service")
	}
	service.Access = nil
	r.Deployment = "staging"
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"api": service}}
	r.ExpectedRevision = initial.Revision
	updated, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Services[0].ServiceID == initial.Services[0].ServiceID {
		t.Fatal("another deployment adopted the saved service")
	}
	retire := r
	retire.Deployment, retire.ExpectedRevision = "production", updated.Revision
	retire.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{}}
	retired, err := d.PushEnvironment(t.Context(), retire)
	if err != nil {
		t.Fatal(err)
	}
	production, err := d.AssignedEnvironment(t.Context(), old.Token, now)
	if err != nil || len(production.Services) != 0 {
		t.Fatal("old deployment retained assignment", err)
	}
	staging, err := d.AssignedEnvironment(t.Context(), current.Token, now)
	if err != nil || staging.AssignmentID != empty.AssignmentID || len(staging.Services) != 1 || staging.Services[0].GrantID != current.GrantID {
		t.Fatal("new deployment did not receive assignment", err)
	}
	for _, id := range []string{initial.Services[0].ServiceID, updated.Services[0].ServiceID} {
		if _, err = d.GetServiceForPublisher(t.Context(), id, old.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("old environment retained publication permission", err)
		}
	}
	a := staging.Services[0]
	trust, err := appliedServiceTargetTrust(service.TargetTLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.PrepareServiceRun(t.Context(), a.ServiceID, current.PublisherIdentity, "http", now, ServiceRunRequest{Metadata: ServiceMetadata{Protocol: "http", TLS: trust, PublisherPool: true, TrustRevision: a.TrustRevision}}); err != nil {
		t.Fatal("private HTTP/TLS assignment is not publishable", err)
	}
	var teamGrants int
	if err = d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.visitor_grants WHERE service_id=$1 AND kind='team' AND revoked_at IS NULL`, a.ServiceID).Scan(&teamGrants); err != nil || teamGrants != 0 {
		t.Fatal("removed declarative team access survived", err)
	}
	r.ExpectedRevision = retired.Revision
	delete(r.Configuration.Services, "api")
	if _, err = d.PushEnvironment(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if _, err = d.GetServiceForPublisher(t.Context(), a.ServiceID, current.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("removed service retained publication permission", err)
	}
}

func TestIntegrationAppliedProjectStorageRotation(t *testing.T) {
	d, databaseURL, now := newControlStateIntegrationDatabaseWithURL(t, "applied_rotation")
	r := appliedProjectRequest(t, d, now)
	r.Configuration.Services["database"] = ProjectServiceConfiguration{Protocol: "postgres", Target: "private.internal:5432"}
	localRequest := projectServiceSelection(r, "local", "web")
	localApplied, err := d.ApplyProjectConfiguration(t.Context(), localRequest)
	if err != nil {
		t.Fatal(err)
	}
	remoteRequest := projectServiceSelection(r, "remote", "database")
	remoteRequest.ExpectedRevision = localApplied.Revision
	host := pairPublicationHost(t, d, &remoteRequest)
	if _, err := d.PushEnvironment(t.Context(), remoteRequest); err != nil {
		t.Fatal(err)
	}
	before, err := d.GetProjectConfiguration(t.Context(), r.TeamID, r.ProjectKey, r.ActorID, "local")
	if err != nil {
		t.Fatal(err)
	}
	access, env := host.assigned(t, d, remoteRequest, false)
	newKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	rotating, err := Open(t.Context(), databaseURL, newKey, testStorageKey, naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer rotating.Close()
	if err = rotating.CompleteStorageKeyRotation(t.Context()); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(t.Context(), databaseURL, newKey, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after, err := reopened.GetProjectConfiguration(t.Context(), r.TeamID, r.ProjectKey, r.ActorID, "local")
	if err != nil || after.ConfigurationHash != before.ConfigurationHash || after.Configuration.Services["web"].Target != before.Configuration.Services["web"].Target {
		t.Fatal("applied target cannot be read after dropping the old key", err)
	}
	assignments, err := reopened.AssignedEnvironment(t.Context(), access.Token, now)
	if err != nil || !reflect.DeepEqual(assignments, env) {
		t.Fatal("deployment targets cannot be read after dropping the old key", err)
	}
}

func TestIntegrationAppliedProjectLocalDeferredTargets(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "applied_local_descriptors")
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{
		"app":      {Target: "app"},
		"preview":  {Target: "app", Public: new(true), Ephemeral: true},
		"database": {Protocol: "postgres", Target: "compose:postgres:5432"},
		"cache":    {Protocol: "tcp", Target: "docker:cache-1:6379"},
	}}
	r = selectedProjectRequest(r, "local")
	status, err := d.ApplyProjectConfiguration(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	for name, service := range r.Configuration.Services {
		if got := status.Configuration.Services[name]; got.Target != "app" || got.Protocol != service.Protocol && service.Protocol != "" {
			t.Fatal("control retained a local target or lost its protocol")
		}
	}
	if !status.Configuration.Services["preview"].Ephemeral {
		t.Fatal("deferred ephemeral service intent was lost")
	}
	var services int
	if err = d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.services WHERE team_id=$1`, r.TeamID).Scan(&services); err != nil || services != 0 {
		t.Fatal("deferred local target allocated a service", err)
	}
	if _, err = d.ApplyProjectConfiguration(t.Context(), r); err != nil {
		t.Fatal("local descriptor retry was not idempotent", err)
	}
}

func TestIntegrationAppliedProjectHTTPSettingsAndTargetTrust(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "applied_public_settings")
	d.managedURLMode = naming.ManagedURLModeSimple
	r := appliedProjectRequest(t, d, now)
	host := pairPublicationHost(t, d, &r)
	trust := appliedTargetTrust(t, "upstream.internal")
	total := 100
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{"web": {
		Name: "application", Target: "https://192.0.2.8:8443", TargetTLS: trust,
		HTTP: &config.HTTPService{Access: &config.Access{Mode: "restricted", IP: []string{"192.0.2.10"}}, Limits: &config.WorkLimits{Total: &total}},
	}}}
	r = selectedProjectRequest(r, "production")
	status, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	id := status.Services[0].ServiceID
	u, err := d.GetService(t.Context(), id, r.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	if u.Endpoint == nil || u.Endpoint.Public || !strings.HasPrefix(u.Endpoint.Hostname, "application.") || status.Services[0].Public {
		t.Fatalf("HTTP settings overrode deployment reachability: %+v", u)
	}
	checkIP := func(allowed, denied string) {
		t.Helper()
		q := controlstatedb.New(d.pool)
		if _, err := d.serviceHTTPSourcePolicy(t.Context(), q, id, netip.MustParseAddr(allowed)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.serviceHTTPSourcePolicy(t.Context(), q, id, netip.MustParseAddr(denied)); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("service HTTP source filter widened", err)
		}
	}
	checkIP("192.0.2.10", "203.0.113.10")
	access := host.access(t, d, r, false)
	initial, err := d.AssignedEnvironment(t.Context(), access.Token, now)
	if err != nil || len(initial.Services) != 1 {
		t.Fatal("missing initial web assignment", err)
	}
	a := initial.Services[0]
	if a.Configuration.TargetTLS == nil || *a.Configuration.TargetTLS != *trust || a.Configuration.HTTP.Access.IP[0] != "192.0.2.10/32" {
		t.Fatalf("assignment lost target trust or HTTP settings: %+v", a.Configuration)
	}
	approved, err := d.GetServiceForPublisher(t.Context(), id, access.PublisherIdentity, now)
	if err != nil || approved.HTTPLimits == nil || *approved.HTTPLimits.Total != 100 {
		t.Fatal("publisher did not receive approved HTTP limits", err)
	}
	s := r.Configuration.Services["web"]
	s.HTTP.Access = &config.Access{Mode: "restricted", IP: []string{"203.0.113.0/24"}}
	s.HTTP.Limits.Total = new(250)
	r.Configuration.Services["web"] = s
	r.ExpectedRevision = 1
	updated, err := d.PushEnvironment(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Services[0].ServiceID != id {
		t.Fatal("changing HTTP settings replaced its service")
	}
	checkIP("203.0.113.10", "192.0.2.10")
	current, err := d.AssignedEnvironment(t.Context(), access.Token, now)
	if err != nil || current.AssignmentID != initial.AssignmentID || current.Revision <= initial.Revision ||
		len(current.Services) != 1 || current.Services[0].GrantID != access.GrantID {
		t.Fatal("policy update replaced the assignment or lost its revision", err)
	}
	if current.Services[0].Configuration.HTTP.Access.IP[0] != "203.0.113.0/24" || *current.Services[0].Configuration.TargetTLS != *trust {
		t.Fatal("updated assignment dropped HTTP policy or target trust")
	}
	if *current.Services[0].Configuration.HTTP.Limits.Total != 250 {
		t.Fatal("updated HTTP limits lost")
	}
	var sealed []byte
	if err = d.pool.QueryRow(t.Context(), `SELECT configuration_ciphertext FROM control.applied_projects WHERE team_id=$1 AND project_key=$2`, r.TeamID, r.ProjectKey).Scan(&sealed); err != nil || bytes.Contains(sealed, []byte(trust.Hostname)) || bytes.Contains(sealed, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("target metadata snapshot was not encrypted", err)
	}
	// a named remote deployment cannot silently turn into an ephemeral service.
	ephemeral := r
	ephemeral.ExpectedRevision = updated.Revision
	ephemeralService := ephemeral.Configuration.Services["web"]
	ephemeralService.Ephemeral = true
	ephemeral.Configuration.Services["web"] = ephemeralService
	if _, err := d.ApplyProjectConfiguration(t.Context(), ephemeral); !errors.Is(err, ErrProjectConfigurationInvalid) {
		t.Fatal("unsupported ephemeral saved deployment was silently accepted", err)
	}
	// a corrupt stored rate must deny admission instead of reaching pointer
	// conversion in the publisher projection.
	period := config.Duration(time.Second)
	s.HTTP.Limits.Rate = &config.Rate{Per: &period}
	deployment, err := controlstatedb.New(d.pool).LockDeploymentByID(t.Context(), current.EnvironmentID)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.openDeploymentConfiguration(deployment)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Services["web"] = s
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := d.storageKey.Seal(deploymentConfigurationContext(deployment.ID), encoded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.pool.Exec(t.Context(), `UPDATE control.deployments SET configuration_ciphertext=$2,storage_key_id=$3 WHERE id=$1`, deployment.ID, encrypted, d.storageKey.CurrentID()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.serviceHTTPSourcePolicy(t.Context(), controlstatedb.New(d.pool), id, netip.MustParseAddr("203.0.113.10")); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("malformed stored HTTP limits admitted a visitor", err)
	}
}
