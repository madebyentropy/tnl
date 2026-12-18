package state

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationAppliedProjectPrivateOwnershipTransitions(t *testing.T) {
	for _, worktrees := range []int{0, 2} {
		for _, members := range []int{0, 2} {
			for _, active := range []bool{false, true} {
				for _, extra := range []bool{false, true} {
					t.Run(fmt.Sprintf("worktrees=%d/members=%d/active=%t/extra=%t", worktrees, members, active, extra), func(t *testing.T) {
						testAppliedPrivateOwnershipTransitions(t, worktrees, members, active, extra)
					})
				}
			}
		}
	}
}

func testAppliedPrivateOwnershipTransitions(t *testing.T, worktrees, members int, active, extra bool) {
	d, now, _, leases := newPublishRunPrerequisites(t)
	ctx := t.Context()
	r := appliedProjectRequest(t, d, now)
	if _, err := d.pool.Exec(ctx, `UPDATE control.teams SET kind='organization' WHERE id=$1`, r.TeamID); err != nil {
		t.Fatal(err)
	}
	reader := addAuthorityMember(t, d, now, r.ActorID, r.TeamID, "ownership-reader", TeamRoleMember)
	outsider := finalVisitorIdentity(t, d, now, "ownership-outsider@example.test")
	digest := sha256.Sum256([]byte("tnl-target-tls/v1\x00database.internal\x00"))
	local := ProjectServiceConfiguration{Name: "database", Protocol: "postgres", Target: "localhost:5432", TargetTLS: &ProjectTargetTLS{Hostname: "database.internal", Digest: hex.EncodeToString(digest[:])}, Access: &ProjectServiceAccess{Team: true}}
	r.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{"db": local}}
	remoteRequest := projectServiceSelection(r, "production")
	host := pairPublicationHost(t, d, &remoteRequest)
	if members != 0 {
		remoteRequest.Configuration.Services["db"] = local
	}
	remoteApplied := applyPrivateOwnershipRevision(t, d, remoteRequest)
	var replicas []PublisherAccess
	register := func() {
		for range 2 {
			replicas = append(replicas, host.access(t, d, remoteRequest, false))
		}
	}
	if members != 0 {
		register()
		remoteRequest.ExpectedRevision = remoteApplied.Revision
		delete(remoteRequest.Configuration.Services, "db")
		remoteApplied = applyPrivateOwnershipRevision(t, d, remoteRequest)
	}
	r = projectServiceSelection(r, "local", "db")
	r.ExpectedRevision = remoteApplied.Revision
	initial := applyPrivateOwnershipRevision(t, d, r)
	assertPrivateOwnershipEntry(t, d, r, initial, "local")
	assertPrivateOwnershipAssignments(t, d, replicas, initial, r.ActorID, now)
	realize := func() []appliedPrivateResource {
		var resources []appliedPrivateResource
		for i := range worktrees {
			request := RealizeLocalProjectServiceRequest{TeamID: r.TeamID, ProjectKey: r.ProjectKey, SourceFingerprint: r.SourceFingerprint, Service: "db", WorktreeKey: fmt.Sprintf("checkout-%d", i), ActorID: r.ActorID, Configuration: local, Now: now}
			value, err := d.RealizeLocalProjectService(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			retry, err := d.RealizeLocalProjectService(ctx, request)
			if err != nil || !reflect.DeepEqual(value, retry) || value.ServiceID == "" || value.Metadata == nil || value.Metadata.PublisherPool {
				t.Fatal("local realization lost its independent resource", value, retry, err)
			}
			resource := inspectAppliedPrivateResource(t, d, r, value.ServiceID, localProjectServiceName(request, local.Name), false, outsider, extra)
			if active {
				e := publisherEnrollment(t, d, serviceTestAuthority{TeamID: r.TeamID, ActingIdentityID: r.ActorID}, PublisherScope{TeamID: r.TeamID, Kind: "service", ServiceID: value.ServiceID}, now)
				public, key, err := publisherproof.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				publisher, err := d.RedeemPublisherEnrollment(ctx, e.Key, public, now)
				if err != nil {
					t.Fatal(err)
				}
				access := publisherAccess(t, d, publisher, key, "", now)
				resource.access = append(resource.access, access)
				resource.runs = append(resource.runs, readyAppliedServiceRun(t, d, access, resource.record, netip.MustParseAddr("127.0.0.1"), leases, now))
			}
			resources = append(resources, resource)
		}
		assertPrivateOwnershipInventory(t, d, reader.IdentityID, resources, active, now)
		if extra {
			assertPrivateOwnershipInventory(t, d, outsider, resources, active, now)
		} else {
			assertPrivateOwnershipInventory(t, d, outsider, nil, false, now)
		}
		return resources
	}
	locals := realize()
	remote := local
	remote.Target = "database.internal:5432"
	r.ExpectedRevision = initial.Revision
	removeLocal := r
	removeLocal.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{}}
	rollback := worktrees == 2 && members == 2 && active && extra
	if rollback {
		assertPrivateOwnershipRollback(t, d, removeLocal)
	}
	removedLocal := applyPrivateOwnershipRevision(t, d, removeLocal)
	r.Deployment, r.ExpectedRevision, r.Via = "production", removedLocal.Revision, remoteRequest.Via
	r.Configuration.Settings = &DeploymentSettings{}
	r.Configuration.Services["db"] = remote
	// exercise rollback after remote allocation/grants, and after remote retirement
	// on the reverse transition. the conflicting name belongs to another definition.
	if rollback {
		assertPrivateOwnershipRollback(t, d, r)
	}
	deployment := applyPrivateOwnershipRevision(t, d, r)
	assertPrivateOwnershipEntry(t, d, r, deployment, "production")
	for _, resource := range locals {
		assertAppliedPrivateRetired(t, d, r, resource)
		if resource.record.ID == deployment.Services[0].ServiceID {
			t.Fatal("deployment adopted a worktree resource")
		}
	}
	assertPrivateOwnershipLocalCount(t, d, r, 0)
	shared := inspectAppliedPrivateResource(t, d, r, deployment.Services[0].ServiceID, local.Name, true, outsider, extra)
	assertPrivateOwnershipAssignments(t, d, replicas, deployment, r.ActorID, now)
	if members != 0 || active {
		// newly registered and already running publishers see the same binding.
		register()
	}
	for _, access := range replicas {
		shared.access = append(shared.access, access)
		approved, err := d.GetServiceForPublisher(ctx, shared.record.ID, access.PublisherIdentity, now)
		if err != nil || !reflect.DeepEqual(approved, shared.record) {
			t.Fatalf("assignment did not authorize exact saved metadata: got=%+v want=%+v err=%v", approved, shared.record, err)
		}
		if active {
			shared.runs = append(shared.runs, readyAppliedServiceRun(t, d, access, approved, netip.MustParseAddr("127.0.0.1"), leases, now))
		}
	}
	assertPrivateOwnershipAssignments(t, d, replicas, deployment, r.ActorID, now)
	assertPrivateOwnershipInventory(t, d, reader.IdentityID, []appliedPrivateResource{shared}, active, now)
	if extra {
		assertPrivateOwnershipInventory(t, d, outsider, []appliedPrivateResource{shared}, active, now)
	}
	if _, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, reader.IdentityID, "local"); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("visitor read manager configuration", err)
	}
	projection, err := d.GetProjectPublicMetadata(ctx, r.TeamID, r.ProjectKey, r.ActorID, now)
	if err != nil || len(projection.Services) != 0 {
		t.Fatal("private resource leaked into public metadata", projection, err)
	}
	if _, err = d.GetProjectPublicMetadata(ctx, r.TeamID, r.ProjectKey, reader.IdentityID, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("private visitor permission authorized public project metadata", err)
	}
	applyPrivateOwnershipRevision(t, d, r)
	r.ExpectedRevision = deployment.Revision
	removeRemote := r
	removeRemote.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{}}
	if rollback {
		assertPrivateOwnershipRollback(t, d, removeRemote)
	}
	removedRemote := applyPrivateOwnershipRevision(t, d, removeRemote)
	r.Deployment, r.ExpectedRevision, r.Via = "local", removedRemote.Revision, ""
	r.Configuration.Settings = nil
	r.Configuration.Services["db"] = local
	deferred := applyPrivateOwnershipRevision(t, d, r)
	assertPrivateOwnershipEntry(t, d, r, deferred, "local")
	assertAppliedPrivateRetired(t, d, r, shared)
	assertPrivateOwnershipLocalCount(t, d, r, 0)
	assertPrivateOwnershipAssignments(t, d, replicas, deferred, r.ActorID, now)
	assertPrivateOwnershipInventory(t, d, reader.IdentityID, nil, false, now)
	assertPrivateOwnershipInventory(t, d, outsider, nil, false, now)
	newLocals := realize()
	for _, resource := range newLocals {
		if resource.record.ID == shared.record.ID {
			t.Fatal("local runtime adopted the retired deployment resource")
		}
		for _, old := range locals {
			if resource.record.ID == old.record.ID {
				t.Fatal("local runtime resurrected a retired worktree resource")
			}
		}
	}
	assertPrivateOwnershipLocalCount(t, d, r, worktrees)
	// repeating either normalized hash preserves grants and realizations too.
	applyPrivateOwnershipRevision(t, d, r)
	r.ExpectedRevision = deferred.Revision
	removeLocal = r
	removeLocal.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{}}
	removedLocal = applyPrivateOwnershipRevision(t, d, removeLocal)
	r.Deployment, r.ExpectedRevision, r.Via = "production", removedLocal.Revision, remoteRequest.Via
	r.Configuration.Settings = &DeploymentSettings{}
	r.Configuration.Services["db"] = remote
	regrouped := applyPrivateOwnershipRevision(t, d, r)
	assertPrivateOwnershipEntry(t, d, r, regrouped, "production")
	if regrouped.Services[0].ServiceID == shared.record.ID {
		t.Fatal("reusing a definition name resurrected its retired resource")
	}
	for _, resource := range newLocals {
		assertAppliedPrivateRetired(t, d, r, resource)
	}
	assertPrivateOwnershipAssignments(t, d, replicas, regrouped, r.ActorID, now)
	register()
	assertPrivateOwnershipAssignments(t, d, replicas, regrouped, r.ActorID, now)
}

type appliedPrivateResource struct {
	record ServiceRecord
	grants []ServiceGrant
	access []PublisherAccess
	runs   []ServiceRunState
}

func inspectAppliedPrivateResource(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, id, name string, pool bool, outsider string, extra bool) appliedPrivateResource {
	t.Helper()
	ctx := t.Context()
	value, err := d.GetService(ctx, id, r.ActorID)
	trust, trustErr := appliedServiceTargetTrust(r.Configuration.Services["db"].TargetTLS)
	if err != nil || trustErr != nil || !opaqueid.Valid(id, opaqueid.ServicePrefix) || value.ID != id || value.TeamID != r.TeamID || value.Name != name || !value.Enabled || value.Protocol != "postgres" || value.PublisherPool != pool || value.TrustRevision != 1 || !reflect.DeepEqual(value.TLS, trust) {
		t.Fatal("incorrect saved private resource", value, err)
	}
	grants, _, err := d.ListServiceGrants(ctx, id, r.ActorID, "")
	if err != nil || len(grants) != 2 {
		t.Fatal("new resource must have exactly owner and configured team grants", grants, err)
	}
	owner, team := false, false
	for _, g := range grants {
		if g.ServiceID != id || g.RevokedAt != nil {
			t.Fatal("new visitor grant is not exact and current", g)
		}
		owner = owner || g.Kind == "identity" && g.IdentityID == r.ActorID
		team = team || g.Kind == "team" && g.IdentityID == ""
		if g.Kind == "team" {
			if err = d.RevokeServiceGrant(ctx, id, r.ActorID, g.ID, r.Now); !errors.Is(err, ErrProjectManaged) {
				t.Fatal("transition lost configured visitor grant ownership", err)
			}
		}
	}
	if !owner || !team {
		t.Fatal("new resource inherited old visitor grants", grants)
	}
	if extra {
		declaration, digest, err := d.GetServiceConfiguration(ctx, id, r.ActorID)
		if err != nil || declaration == nil {
			t.Fatal("cannot inspect private resource configuration before visitor grant", err)
		}
		g, err := d.CreateServiceGrant(ctx, id, r.ActorID, "extra/"+id, "identity", outsider, nil, r.Now)
		if err != nil || !opaqueid.Valid(g.ID, opaqueid.ServiceGrantPrefix) || g.ServiceID != id || g.Kind != "identity" || g.IdentityID != outsider || g.InvitationID != "" || !g.CreatedAt.Equal(r.Now) || g.ExpiresAt != nil || g.RevokedAt != nil {
			t.Fatal("extra visitor grant is not exact and current", g, err)
		}
		grants = append(grants, g)
		// one new visitor grant advances the saved-service revision, not target
		// trust, endpoint settings, or configuration. derive that sole change
		// from the mutation rather than accepting a new metadata snapshot.
		value.ServiceRevision++
		assertRecord := func() {
			t.Helper()
			saved, err := d.GetService(ctx, id, r.ActorID)
			if err != nil || !reflect.DeepEqual(saved, value) {
				t.Fatalf("visitor grant changed unexpected saved metadata: got=%+v want=%+v err=%v", saved, value, err)
			}
		}
		assertRecord()
		retry, err := d.CreateServiceGrant(ctx, id, r.ActorID, "extra/"+id, "identity", outsider, nil, r.Now)
		if err != nil || !reflect.DeepEqual(retry, g) {
			t.Fatal("extra visitor grant retry did not preserve the exact grant", retry, g, err)
		}
		if _, err = d.CreateServiceGrant(ctx, id, r.ActorID, "extra/"+id, "identity", r.ActorID, nil, r.Now); !errors.Is(err, ErrServiceConflict) {
			t.Fatal("extra visitor grant retry accepted a different identity", err)
		}
		assertRecord()
		savedDeclaration, savedDigest, err := d.GetServiceConfiguration(ctx, id, r.ActorID)
		if err != nil || !reflect.DeepEqual(savedDeclaration, declaration) || savedDigest != digest {
			t.Fatal("visitor grant replaced private resource configuration or its digest", err)
		}
		if _, err = d.GetService(ctx, id, outsider); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("extra visitor grant authorized management metadata", err)
		}
		if _, _, err = d.GetServiceConfiguration(ctx, id, outsider); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("extra visitor grant authorized manager configuration", err)
		}
		if _, _, err = d.ListServices(ctx, r.TeamID, outsider, ""); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("extra visitor grant authorized team management inventory", err)
		}
	}
	if err = d.DeleteService(ctx, id, r.ActorID, observedServiceDeletion(t, d, id), r.Now); !errors.Is(err, ErrProjectManaged) {
		t.Fatal("transition lost definition ownership", err)
	}
	return appliedPrivateResource{record: value, grants: grants}
}

func assertPrivateOwnershipEntry(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, status AppliedProjectConfiguration, publisher string) {
	t.Helper()
	wantRevision := status.Revision
	if publisher != "local" {
		if err := d.pool.QueryRow(t.Context(), `SELECT revision FROM control.deployments WHERE team_id=$1 AND project_key=$2 AND name=$3 AND deleted_at IS NULL`, r.TeamID, r.ProjectKey, publisher).Scan(&wantRevision); err != nil {
			t.Fatal(err)
		}
	}
	if len(status.Services) != 1 || status.Services[0].Service != "db" || status.Services[0].Deployment != publisher || status.Services[0].DesiredRevision != wantRevision {
		t.Fatal("incorrect applied service", status.Services)
	}
	s := status.Services[0]
	var privateID, deploymentID, visitorGrant string
	if err := d.pool.QueryRow(t.Context(), `SELECT COALESCE(service_id,''),COALESCE(deployment_id,''),COALESCE(visitor_grant_id,'') FROM control.applied_project_services WHERE team_id=$1 AND project_key=$2 AND service='db'`, r.TeamID, r.ProjectKey).Scan(&privateID, &deploymentID, &visitorGrant); err != nil {
		t.Fatal(err)
	}
	if publisher == "local" {
		if s.Kind != "local" || s.ServiceID != "" || s.TrustRevision != 0 || privateID != "" || deploymentID != "" || visitorGrant != "" {
			t.Fatal("local apply must defer resource and grant allocation", s)
		}
	} else if s.Kind != "service" || !opaqueid.Valid(s.ServiceID, opaqueid.ServicePrefix) || privateID != s.ServiceID || deploymentID == "" || visitorGrant == "" || s.TrustRevision != 1 {
		t.Fatal("deployment apply committed an incomplete private resource", s)
	}
}

func assertPrivateOwnershipAssignments(t *testing.T, d *Database, replicas []PublisherAccess, status AppliedProjectConfiguration, actor string, now time.Time) {
	t.Helper()
	desired := status.Configuration.Services["db"]
	if status.Deployment != "local" {
		if status.Configuration.Settings == nil || desired.DomainID == "" || desired.DomainID != status.Configuration.Settings.DomainID {
			t.Fatal("desired configuration lost its captured domain")
		}
		saved, err := d.GetProjectConfiguration(t.Context(), status.TeamID, status.ProjectKey, actor, status.Deployment)
		if err != nil || saved.Configuration.Services["db"].DomainID != desired.DomainID {
			t.Fatal("desired domain did not persist independently of publisher assignments", err)
		}
	}
	var count int
	if err := d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.deployment_publisher_service_grants WHERE team_id=$1 AND project_key=$2`, status.TeamID, status.ProjectKey).Scan(&count); err != nil || count != 0 {
		t.Fatal("unexpected exact deployment grants", count, err)
	}
	for _, replica := range replicas {
		var revision int64
		var assignment string
		if err := d.pool.QueryRow(t.Context(), `SELECT e.revision,a.id FROM control.integration_publisher_scopes s
			JOIN control.integration_assignments a ON a.id=s.assignment_id AND a.revoked_at IS NULL
			JOIN control.deployments e ON e.id=a.environment_id AND e.deleted_at IS NULL
			WHERE s.grant_id=$1 AND s.publisher_identity_id=$2 AND e.team_id=$3 AND e.project_key=$4 AND e.name='production'`,
			replica.GrantID, replica.ID, status.TeamID, status.ProjectKey).Scan(&revision, &assignment); err != nil {
			t.Fatal(err)
		}
		assignments, err := d.AssignedEnvironment(t.Context(), replica.Token, now)
		if err != nil || assignments.Revision != revision || assignments.AssignmentID != assignment {
			t.Fatal("deployment lost current configuration", err)
		}
		if status.Deployment == "local" {
			if len(assignments.Services) != 0 {
				t.Fatal("publisher retained a local, retired, or unapproved assignment")
			}
			continue
		}
		if len(assignments.Services) != 1 {
			t.Fatal("deployment lost its private assignment")
		}
		a := assignments.Services[0]
		if a.Configuration.Public != nil || a.Configuration.Hostname != "" || a.Configuration.DomainID != "" {
			t.Fatal("publisher assignment retained control-owned endpoint settings")
		}
		// derive the expected boundary independently of the projection under test.
		serving := desired
		serving.Public, serving.Hostname, serving.DomainID = nil, "", ""
		if a.Service != "db" || a.ServiceID != status.Services[0].ServiceID || a.TrustRevision != status.Services[0].TrustRevision || !reflect.DeepEqual(a.Configuration, serving) {
			t.Fatal("deployment received wrong private resource or metadata", a)
		}
		if a.GrantID != replica.GrantID || assignments.AssignmentID != status.AssignmentID {
			t.Fatal("binding edit replaced the publisher assignment or grant")
		}
	}
}

func assertPrivateOwnershipInventory(t *testing.T, d *Database, actor string, resources []appliedPrivateResource, ready bool, now time.Time) {
	t.Helper()
	items, _, err := d.ListAvailableServices(t.Context(), actor, "", "connector", now)
	if err != nil || len(items) != len(resources) {
		t.Fatal("visitor inventory retained old resources or lost current resources", items, err)
	}
	for _, resource := range resources {
		index := slices.IndexFunc(items, func(item ServiceInventory) bool { return item.ID == resource.record.ID })
		// visitor inventory retains protocol, pool, trust revision and endpoint,
		// not the publisher's target TLS declaration.
		want := resource.record.ServiceMetadata
		want.TLS = nil
		if index < 0 || !reflect.DeepEqual(items[index].ServiceMetadata, want) || (items[index].ServiceRunID != "") != ready {
			t.Fatal("authorized inventory lost exact metadata or readiness", items)
		}
	}
}

func assertPrivateOwnershipLocalCount(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, want int) {
	t.Helper()
	var count int
	if err := d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.local_project_services WHERE team_id=$1 AND project_key=$2`, r.TeamID, r.ProjectKey).Scan(&count); err != nil || count != want {
		t.Fatal("unexpected realized worktree resources", count, err)
	}
}

func assertAppliedPrivateRetired(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, resource appliedPrivateResource) {
	t.Helper()
	ctx := t.Context()
	var retired bool
	if err := d.pool.QueryRow(ctx, `SELECT NOT enabled AND deleted_at IS NOT NULL FROM control.services WHERE id=$1`, resource.record.ID).Scan(&retired); err != nil || !retired {
		t.Fatal("old resource was not retired", err)
	}
	for _, g := range resource.grants {
		if err := d.pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM control.visitor_grants WHERE id=$1`, g.ID).Scan(&retired); err != nil || !retired {
			t.Fatal("old visitor grant survived retirement", g.ID, err)
		}
	}
	for _, access := range resource.access {
		if access.Scope.Kind == DeploymentCredentialGrant {
			if env, err := d.AssignedEnvironment(ctx, access.Token, r.Now); err != nil || len(env.Services) != 0 {
				t.Fatal("retiring the last service changed the assignment or retained its target", err)
			}
		} else {
			if err := d.pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM control.publisher_grants WHERE id=$1`, access.GrantID).Scan(&retired); err != nil || !retired {
				t.Fatal("old publisher grant survived retirement", err)
			}
			if _, err := d.AuthenticatePublisherAccess(ctx, access.Token, "", r.Now); !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("old publisher access survived retirement", err)
			}
		}
		if _, err := d.GetServiceForPublisher(ctx, resource.record.ID, access.PublisherIdentity, r.Now); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("old publisher still reads retired metadata", err)
		}
	}
	for _, run := range resource.runs {
		if _, err := d.HeartbeatServiceRun(ctx, run.ServiceID, run.RunID, run.Token, r.Now, ServiceRunHealth{Healthy: true, StreamCapacity: 64, ActiveStreams: 0}); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("old run survived retirement", err)
		}
		if err := d.pool.QueryRow(ctx, `SELECT state='closed' AND closed_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM control.service_connection_slots WHERE service_run_id=$1 AND session_open) FROM control.service_runs WHERE id=$1`, run.RunID).Scan(&retired); err != nil || !retired {
			t.Fatal("retirement left a run or connection slot open", err)
		}
	}
}

func readyAppliedServiceRun(t *testing.T, d *Database, access PublisherAccess, service ServiceRecord, observedSourceIP netip.Addr, leases map[string]RelayLease, now time.Time, certificateLifetime ...time.Duration) ServiceRunState {
	t.Helper()
	prepared, err := d.PrepareServiceRun(t.Context(), service.ID, access.PublisherIdentity, "ownership", now, ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	run, err := d.StartServiceRun(t.Context(), service.ID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, now)
	if err != nil {
		t.Fatal(err)
	}
	installPrivateTestCertificate(t, d, prepared, run, now, certificateLifetime...)
	for _, slot := range run.Connections {
		lease := leases[slot.RelayServiceID].RelayLeaseIdentity
		if _, err = d.ClaimServicePublisherConnection(t.Context(), slot.PublisherConnectionID, service.ID, run.RunID, run.RunNumber, slot.Revision, slot.Credential, observedSourceIP, lease, now); err != nil {
			t.Fatal(err)
		}
		if _, err = d.ReadyServicePublisherConnection(t.Context(), slot.PublisherConnectionID, run.RunID, run.RunNumber, slot.Revision, lease, now); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := d.HeartbeatServiceRun(t.Context(), service.ID, run.RunID, run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil || state.State != "ready" {
		t.Fatal("private assignment is not ready", err)
	}
	return run
}

func applyPrivateOwnershipRevision(t *testing.T, d *Database, r ApplyProjectConfigurationRequest) AppliedProjectConfiguration {
	t.Helper()
	status, err := d.ApplyProjectConfiguration(t.Context(), r)
	if err != nil {
		t.Fatal("apply ownership transition", err)
	}
	before := privateOwnershipSnapshot(t, d)
	retry, err := d.ApplyProjectConfiguration(t.Context(), r)
	if err != nil {
		t.Fatal("retry ownership transition", err)
	}
	if !reflect.DeepEqual(before, privateOwnershipSnapshot(t, d)) {
		t.Fatal("same-hash retry changed resources, grants, runs, or saved state")
	}
	if !reflect.DeepEqual(status, retry) {
		t.Fatal("same-hash retry changed publisher or configuration facts")
	}
	return status
}

func assertPrivateOwnershipRollback(t *testing.T, d *Database, r ApplyProjectConfigurationRequest) {
	t.Helper()
	var err error
	r.Configuration, _, err = NormalizeProjectConfiguration(r.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	before := privateOwnershipSnapshot(t, d)
	if r.Deployment != "local" {
		r.Configuration.Services["z-conflict"] = ProjectServiceConfiguration{Name: "conflict", Target: "localhost:9000"}
		r.Configuration.Services["zz-conflict"] = r.Configuration.Services["z-conflict"]
		conflict := selectedProjectRequest(r, r.Deployment)
		for range 2 {
			if _, err = d.ApplyProjectConfiguration(t.Context(), conflict); !errors.Is(err, ErrServiceConflict) {
				t.Fatal("expected late definition name conflict", err)
			}
			if !reflect.DeepEqual(before, privateOwnershipSnapshot(t, d)) {
				t.Fatal("failed ownership transition changed resources, grants, runs, or desired state")
			}
		}
	}
	// force a final revision-write failure, after local realizations have also
	// been retired. their grants, runs, slots, and routing must all roll back.
	delete(r.Configuration.Services, "z-conflict")
	delete(r.Configuration.Services, "zz-conflict")
	if _, err = d.pool.Exec(t.Context(), fmt.Sprintf(`ALTER TABLE control.applied_projects ADD CONSTRAINT reject_ownership_transition CHECK (revision <= %d)`, r.ExpectedRevision)); err != nil {
		t.Fatal(err)
	}
	_, err = d.ApplyProjectConfiguration(t.Context(), r)
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "reject_ownership_transition" {
		t.Fatal("expected final revision-write failure", err)
	}
	if !reflect.DeepEqual(before, privateOwnershipSnapshot(t, d)) {
		t.Fatal("final write failure committed retirement or replacement")
	}
	if _, err = d.pool.Exec(t.Context(), `ALTER TABLE control.applied_projects DROP CONSTRAINT reject_ownership_transition`); err != nil {
		t.Fatal(err)
	}
}

func privateOwnershipSnapshot(t *testing.T, d *Database) map[string]string {
	t.Helper()
	return privateOwnershipSnapshotQuery(t, d.pool)
}

func privateOwnershipSnapshotQuery(t *testing.T, q controlstatedb.DBTX) map[string]string {
	t.Helper()
	result := map[string]string{}
	for _, table := range []string{"applied_projects", "applied_project_services", "local_project_services", "deployments", "deployment_publisher_service_grants", "integration_assignments", "integration_publisher_scopes", "services", "visitor_grants", "publisher_grants", "service_runs", "service_connection_slots", "connector_peer_pairs", "service_audit_events"} {
		var rows string
		if err := q.QueryRow(t.Context(), `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM control.`+table+` r`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		result[table] = rows
	}
	return result
}
