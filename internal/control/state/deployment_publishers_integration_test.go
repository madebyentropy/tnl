package state

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func stagedEnvironments(t *testing.T, d *Database, now time.Time) (ApplyProjectConfigurationRequest, DeploymentScope) {
	t.Helper()
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{
		"db":    {Protocol: "postgres", Target: "database.internal:5432"},
		"web":   {Target: "web.internal:3000"},
		"stage": {Protocol: "postgres", Target: "stage.internal:5432"},
	}}
	production := projectServiceSelection(r, "production", "db", "web")
	first, err := d.ApplyProjectConfiguration(t.Context(), production)
	if err != nil {
		t.Fatal(err)
	}
	staging := projectServiceSelection(r, "staging", "stage")
	staging.ExpectedRevision = first.Revision
	second, err := d.ApplyProjectConfiguration(t.Context(), staging)
	if err != nil {
		t.Fatal(err)
	}
	production.ExpectedRevision = second.Revision
	return production, DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}
}

func TestIntegrationDeploymentPublisherScopeRecoveryAndRevocation(t *testing.T) {
	d, now, _, _ := newPublishRunPrerequisites(t)
	ctx := t.Context()
	r, scope := stagedEnvironments(t, d, now)
	enrollment := seedHistoricalEnrollment(t, d, scope, 2, now)
	a, key := enrollment.member(t, d, now)
	b, otherKey := enrollment.member(t, d, now)
	// a signed request and the exact grant row were sufficient before
	// assignments. check the staged environment before and after a push.
	reject := func(id PublisherIdentity, private publisherproof.PrivateKey, revoked bool) {
		t.Helper()
		grants, err := controlstatedb.New(d.pool).ListPublisherGrants(ctx, id.ID)
		if err != nil || len(grants) != 1 || grants[0].ID != id.GrantID || grants[0].ServiceID.String != enrollment.db.ID || grants[0].RevokedAt.Valid != revoked {
			t.Fatalf("expected one historical exact grant with revoked=%t: %v", revoked, err)
		}
		grant := grants[0]
		service, err := d.GetService(ctx, grant.ServiceID.String, r.ActorID)
		if err != nil || service.Protocol != "postgres" {
			t.Fatal("missing historical target", err)
		}
		assertion, err := publisherproof.Sign(id.ID, id.KeyID, id.GrantID, publisherTestAudience, private, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ExchangePublisherAssertion(ctx, id.ID, id.GrantID, publisherTestAudience, assertion, "", now); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("issued publisher access for a historical enrollment", err)
		}
		if _, err := d.GetServiceForPublisher(ctx, service.ID, id, now); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("historical publisher read the saved service", err)
		}
		if _, err := d.PrepareServiceRun(ctx, service.ID, id, "retired", now, ServiceRunRequest{Metadata: service.ServiceMetadata}); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("historical publisher started a service", err)
		}
	}
	reject(a, key, false)
	r.Configuration.Services["cache"] = ProjectServiceConfiguration{Protocol: "tcp", Target: "cache.internal:6379"}
	r.ServiceDeclarations["cache"] = "tcp"
	updated, err := d.ApplyProjectConfiguration(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	reject(a, key, false)
	runtime := PublisherRuntimeRequest{PublisherIdentityID: a.ID, ScopeID: enrollment.environment, ProcessRunID: strings.Repeat("a", 32), Action: "start", Audience: "https://control.example/v1/publisher-runtime", SourceIP: "8.8.8.8", Now: now}
	runtime.Assertion, err = publisherproof.Sign(a.ID, a.KeyID, publisherproof.RuntimeScope(runtime.ScopeID, runtime.Action, runtime.ProcessRunID, 0), runtime.Audience, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PublisherRuntime(ctx, runtime); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("historical deployment scope acquired runtime authority", err)
	}
	for range 2 {
		if err = d.RevokePublisherIdentity(ctx, r.TeamID, a.ID, r.ActorID, now); err != nil {
			t.Fatal("exact publisher revocation was not repeatable", err)
		}
	}
	reject(a, key, true)
	reject(b, otherKey, false)
	var audited int
	if err := d.pool.QueryRow(ctx, `SELECT count(DISTINCT service_id) FROM control.service_audit_events
		WHERE publisher_identity_id=$1 AND actor_identity_id=$2 AND event_type='deployment.update'`, a.ID, r.ActorID).Scan(&audited); err != nil || audited != 3 {
		t.Fatal("historical revocation lost its environment-wide audit", audited, err)
	}
	r.ExpectedRevision = updated.Revision
	host := pairPublicationHost(t, d, &r)
	if _, err = d.PushEnvironment(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, env := host.assigned(t, d, r, false); len(env.Services) != 3 {
		t.Fatal("paired publisher did not receive all services")
	}
	// assigning the environment retires the old exact grant as well.
	reject(b, otherKey, true)
	page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, host.integration.ID, "", now)
	if err != nil || len(page.Publishers) != 1 {
		t.Fatal("integration inventory counted historical publishers", err)
	}
	wire, err := json.Marshal(page)
	if err != nil || bytes.Contains(wire, []byte("enrollment_key")) || bytes.Contains(wire, []byte("access_token")) || bytes.Contains(wire, []byte("target")) || bytes.Contains(wire, []byte(enrollment.secret)) {
		t.Fatal("publisher read exposed setup secrets or targets", err)
	}
	for _, private := range []publisherproof.PrivateKey{key, otherKey} {
		proof, _ := testPublisherProof(t, host.installation, host.integration.ID, "replay", now)
		proof.PublicKey = private.Public().(publisherproof.PublicKey)
		if _, err := d.RegisterIntegrationPublisher(ctx, proof, now); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("paired installation reused a historical key", err)
		}
	}
}

func TestIntegrationDeploymentHTTPReplicasKeepExactGrantsAfterBootstrapExpiry(t *testing.T) {
	d, now, _, _ := newPublishRunPrerequisites(t)
	ctx := t.Context()
	r := appliedProjectRequest(t, d, now)
	web := ProjectServiceConfiguration{Target: "https://web.internal:8443", Public: new(false), TargetTLS: appliedTargetTrust(t, "web.internal"), RequirePostQuantum: new(true),
		HTTP:    &config.HTTPService{Access: &config.Access{Mode: "anonymous", IP: []string{"192.0.2.0/24"}}, Limits: &config.WorkLimits{Total: new(7)}},
		Traffic: &trafficlimits.Selection{Connections: new(4), Rate: new(2), RatePer: new("1m")}}
	r.Configuration = ProjectConfiguration{Services: map[string]ProjectServiceConfiguration{
		"web": web, "app": {Target: "app"},
	}}
	r = selectedProjectRequest(r, "production")
	host := pairPublicationHost(t, d, &r)
	applied, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	type replica struct {
		proof VerifiedPublisher
		key   publisherproof.PrivateKey
		assignedPublisher
	}
	register := func(proof VerifiedPublisher, key publisherproof.PrivateKey) replica {
		t.Helper()
		p, err := d.RegisterIntegrationPublisher(ctx, proof, proof.VerifiedAt)
		if err != nil || len(p.Assignments) != 1 || p.Assignments[0].ID != applied.AssignmentID {
			t.Fatal("register HTTP replica", err)
		}
		access := integrationPublisherAccess(t, d, p, 0, key, proof.VerifiedAt)
		env, err := d.AssignedEnvironment(ctx, access.Token, proof.VerifiedAt)
		if err != nil || len(env.Services) != 1 || env.Services[0].GrantID != access.GrantID {
			t.Fatal("replica lost its socket target or included app-owned listeners", err)
		}
		return replica{proof, key, assignedPublisher{access, env}}
	}
	first := register(testPublisherProof(t, host.installation, host.integration.ID, "first", now))
	second := register(testPublisherProof(t, host.installation, host.integration.ID, "second", now))
	a, b := first.Services[0], second.Services[0]
	// target TLS is a separate declaration, and duration values are canonical.
	// public reachability remains control's endpoint fact, not publisher intent.
	wantTraffic := *web.Traffic
	wantTraffic.RatePer = new("1m0s")
	if a.Service != "web" || !opaqueid.Valid(a.ServiceID, opaqueid.ServicePrefix) || a.ServiceID != b.ServiceID || a.TrustRevision < 1 || a.GrantID == b.GrantID ||
		first.ID == second.ID || a.Configuration.Public != nil || a.Configuration.Target != "web.internal:8443" ||
		a.Configuration.TargetTLS == nil || a.Configuration.HTTP == nil || a.Configuration.HTTP.Limits == nil || *a.Configuration.HTTP.Limits.Total != 7 ||
		a.Configuration.RequirePostQuantum == nil || !*a.Configuration.RequirePostQuantum || !reflect.DeepEqual(a.Configuration.Traffic, &wantTraffic) {
		t.Fatalf("HTTP assignment lost exact service identity, independent grants, or saved declaration: first=%+v second=%+v configuration=%+v traffic=%+v want traffic=%+v",
			a, b, a.Configuration, a.Configuration.Traffic, web.Traffic)
	}
	wire, err := json.Marshal(a)
	if err != nil || bytes.Contains(wire, []byte(`"service_kind"`)) || !bytes.Contains(wire, []byte(`"trust_revision":"`)) {
		t.Fatal("HTTP assignment retained a separate publication contract", err)
	}
	q := controlstatedb.New(d.pool)
	_, app := host.assigned(t, d, r, true)
	if len(app.Services) != 1 || app.Services[0].Service != "app" || app.Services[0].ServiceID == a.ServiceID || !opaqueid.Valid(app.Services[0].ServiceID, opaqueid.ServicePrefix) {
		t.Fatal("app process did not receive its own HTTP binding")
	}
	// change only reachability. renew both processes before their initial
	// proofs expire and exercise the renewed grants after that deadline.
	r.ExpectedRevision = applied.Revision
	web.Public = new(true)
	r.Configuration.Services["web"] = web
	if _, err := d.PushEnvironment(ctx, r); err != nil {
		t.Fatal(err)
	}
	later := first.proof.ExpiresAt.Add(time.Second)
	if _, err := d.RegisterIntegrationPublisher(ctx, first.proof, later); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("expired proof renewed a replica", err)
	}
	for _, original := range []*replica{&first, &second} {
		proof := original.proof
		proof.VerifiedAt, proof.ExpiresAt = now.Add(time.Minute), now.Add(3*time.Minute)
		renewed := register(proof, original.key)
		if renewed.ID != original.ID || renewed.KeyID != original.KeyID || renewed.GrantID != original.GrantID ||
			renewed.AssignmentID != original.AssignmentID || renewed.Services[0].ServiceID != a.ServiceID {
			t.Fatal("endpoint edit or renewal replaced the original grant or signing key")
		}
		*original = renewed
		access := renewed.PublisherAccess
		assignments, err := d.AssignedEnvironment(ctx, access.Token, later)
		if err != nil || len(assignments.Services) != 1 || assignments.Services[0].GrantID != access.GrantID {
			t.Fatal("renewed assignment did not survive initial proof expiry", err)
		}
		assignment := assignments.Services[0]
		saved, err := d.GetServiceForPublisher(ctx, a.ServiceID, access.PublisherIdentity, later)
		if err != nil || !saved.RequirePostQuantum || saved.HTTPLimits == nil || *saved.HTTPLimits.Total != 7 || saved.TLS == nil {
			t.Fatal("service worker lost saved target TLS, PQ, or HTTP request limits", err)
		}
		request := ServiceRunRequest{Metadata: saved.ServiceMetadata, TrafficSelection: assignment.Configuration.Traffic}
		prepared, err := d.PrepareServiceRun(ctx, a.ServiceID, access.PublisherIdentity, "http-replica", later, request)
		if err != nil || prepared.Traffic.Connections != 4 || prepared.Traffic.Rate != 2 || prepared.Traffic.RatePer != time.Minute {
			t.Fatal("ordinary HTTP service run lost saved traffic settings", err)
		}
	}
	mode, err := d.serviceHTTPSourcePolicy(ctx, q, a.ServiceID, netip.MustParseAddr("192.0.2.10"))
	if err != nil || mode != VisitorAccessAnonymous {
		t.Fatal("saved HTTP access policy was not available to the ordinary service", err)
	}
	if _, err := d.serviceHTTPSourcePolicy(ctx, q, a.ServiceID, netip.MustParseAddr("198.51.100.10")); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("saved HTTP IP restriction was lost", err)
	}
	if err := d.RevokePublisherIdentity(ctx, r.TeamID, first.ID, r.ActorID, later); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AssignedEnvironment(ctx, first.Token, later); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("revoked HTTP replica retained its renewed lease", err)
	}
	sibling, err := d.AssignedEnvironment(ctx, second.Token, later)
	if err != nil || len(sibling.Services) != 1 || sibling.Services[0].GrantID != b.GrantID {
		t.Fatal("revoking one HTTP replica disturbed its sibling's assignment", err)
	}
}

func TestIntegrationDeploymentPublisherAssignmentsRejectUnavailableServices(t *testing.T) {
	for _, unavailable := range []string{"disabled", "expired", "revoked-grant", "expired-grant"} {
		t.Run(unavailable, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "publisher_unavailable")
			r := projectServiceSelection(appliedProjectRequest(t, d, now), "production", "web")
			host := pairPublicationHost(t, d, &r)
			_, err := d.PushEnvironment(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			access, env := host.assigned(t, d, r, false)
			assignment := env.Services[0]
			switch unavailable {
			case "disabled":
				_, err = d.pool.Exec(t.Context(), `UPDATE control.services SET enabled=false WHERE id=$1`, assignment.ServiceID)
			case "expired":
				_, err = d.pool.Exec(t.Context(), `UPDATE control.services SET expires_at=$2 WHERE id=$1`, assignment.ServiceID, now.Add(time.Second))
			case "revoked-grant":
				_, err = d.pool.Exec(t.Context(), `UPDATE control.publisher_grants SET revoked_at=$2 WHERE id=$1`, assignment.GrantID, now)
			case "expired-grant":
				_, err = d.pool.Exec(t.Context(), `UPDATE control.publisher_grants SET expires_at=$2 WHERE id=$1`, assignment.GrantID, now.Add(time.Second))
			}
			if err != nil {
				t.Fatal(err)
			}
			after, err := d.AssignedEnvironment(t.Context(), access.Token, now.Add(time.Second))
			if unavailable == "disabled" || unavailable == "expired" {
				if err != nil || len(after.Services) != 0 {
					t.Fatal("unavailable service retained an assignment", err)
				}
			} else if !errors.Is(err, ErrPublisherIdentity) {
				t.Fatal("unavailable grant retained assignment access", err)
			}
		})
	}
}

func TestIntegrationDeploymentPublisherApprovalCannotFollowReusedBindings(t *testing.T) {
	for _, test := range []struct{ protocol, mutation string }{
		{"postgres", "protocol"}, {"postgres", "remove"}, {"http", "protocol"}, {"http", "remove"},
	} {
		t.Run(test.protocol+"/"+test.mutation, func(t *testing.T) {
			d, now := newControlStateIntegrationDatabase(t, "publisher_approval_"+test.mutation)
			r, scope := stagedEnvironments(t, d, now)
			if test.protocol == "http" {
				service := r.Configuration.Services["db"]
				service.Protocol, service.Public = test.protocol, new(false)
				r.Configuration.Services["db"] = service
				r.ServiceDeclarations["db"] = test.protocol
				applied, err := d.ApplyProjectConfiguration(t.Context(), r)
				if err != nil {
					t.Fatal(err)
				}
				r.ExpectedRevision = applied.Revision
			}
			enrollment := seedHistoricalEnrollment(t, d, scope, 1, now)
			replica, _ := enrollment.member(t, d, now)
			db := r.Configuration.Services["db"]
			if test.mutation == "protocol" {
				changed := db
				changed.Protocol = "mysql"
				r.Configuration.Services["db"] = changed
				r.ServiceDeclarations["db"] = changed.Protocol
			} else {
				delete(r.Configuration.Services, "db")
			}
			updated, err := d.ApplyProjectConfiguration(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			r.ExpectedRevision = updated.Revision
			r.Configuration.Services["db"] = db
			r.ServiceDeclarations["db"] = db.Protocol
			restored, err := d.ApplyProjectConfiguration(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			grants, err := controlstatedb.New(d.pool).ListPublisherGrants(t.Context(), replica.ID)
			if err != nil || len(grants) != 1 || !grants[0].RevokedAt.Valid {
				t.Fatal("rollback or a reused name restored retired approval", err)
			}
			r.ExpectedRevision = restored.Revision
			host := pairPublicationHost(t, d, &r)
			if _, err := d.PushEnvironment(t.Context(), r); err != nil {
				t.Fatal(err)
			}
			_, env := host.assigned(t, d, r, false)
			current, err := d.GetDeployment(t.Context(), scope, r.Deployment)
			if err != nil || len(env.Services) != 2 || env.Services[0].ServiceID != current.Services["db"].ID || env.Services[0].Configuration.Protocol != test.protocol {
				t.Fatal("paired publisher missed the restored binding", err)
			}
			if _, err := d.GetServiceForPublisher(t.Context(), current.Services["db"].ID, replica, now); !errors.Is(err, ErrServiceAccess) {
				t.Fatal("reused service name restored historical authority", err)
			}
		})
	}
}

func TestIntegrationDeploymentPublisherRecoverySurvivesStorageRotation(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "publisher_enrollment_rotation")
	_, scope := stagedEnvironments(t, d, now)
	original := seedHistoricalEnrollment(t, d, scope, 1, now)
	var sealed []byte
	if err := d.pool.QueryRow(t.Context(), `SELECT secret_ciphertext FROM control.deployment_publisher_enrollments WHERE id=$1`, original.id).Scan(&sealed); err != nil || len(sealed) == 0 || bytes.Contains(sealed, []byte(original.secret)) {
		t.Fatal("recoverable setup secret was not encrypted", err)
	}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	rotated, err := Open(t.Context(), d.pool.Config().ConnString(), key, testStorageKey, d.managedURLMode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rotated.Close)
	if err = rotated.CompleteStorageKeyRotation(t.Context()); err != nil {
		t.Fatal(err)
	}
	current, err := Open(t.Context(), d.pool.Config().ConnString(), key, "", d.managedURLMode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(current.Close)
	var keyID string
	var rotatedBytes []byte
	if err := current.pool.QueryRow(t.Context(), `SELECT storage_key_id,secret_ciphertext
		FROM control.deployment_publisher_enrollments WHERE id=$1`, original.id).Scan(&keyID, &rotatedBytes); err != nil || keyID != current.storageKey.CurrentID() || bytes.Equal(sealed, rotatedBytes) {
		t.Fatal("storage rotation skipped a historical record", err)
	}
	recovered, _, err := current.openSecret(keyID, deploymentPublisherEnrollmentContext(original.id), rotatedBytes)
	if err != nil || string(recovered) != original.secret {
		t.Fatal("storage rotation changed the historical secret", err)
	}
}

func TestIntegrationDeploymentPublisherManagerRevocationDuringLockWait(t *testing.T) {
	for _, operation := range []string{"approve", "review", "get", "list", "revoke"} {
		t.Run(operation, func(t *testing.T) {
			f := newDeploymentPublicationFixture(t)
			d, now, r := f.d, f.now, f.project
			replica := f.host.register(t, d, r, false)
			ref, err := d.RecordVerifiedInstallation(t.Context(), testInstallation(r, "second", "ecs"), now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err = controlstatedb.New(gate).LockLocalTeamForMutation(ctx, r.TeamID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			workers.Go(func() {
				var err error
				switch operation {
				case "approve":
					_, err = d.ApproveIntegration(ctx, r.TeamID, r.ActorID, ref, now)
				case "review":
					_, err = d.GetIntegrationSetup(ctx, r.TeamID, r.ActorID, ref, now)
				case "get":
					_, err = d.GetDeployment(ctx, DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}, f.production.ID)
				case "list":
					_, err = d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, f.host.integration.ID, "", now)
				case "revoke":
					err = d.RevokePublisherIdentity(ctx, r.TeamID, replica.ID, r.ActorID, now)
				}
				done <- err
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			if _, err = gate.Exec(ctx, `UPDATE control.identities SET disabled_at=$2 WHERE id=$1`, r.ActorID, now); err != nil {
				t.Fatal(err)
			}
			if err = gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			want := ErrServiceAccess
			if operation == "revoke" {
				want = ErrPublisherIdentity
			}
			if err = awaitIntegrationResult(t, ctx, done); !errors.Is(err, want) {
				t.Fatal("publisher management escaped revocation during a lock wait", err)
			}
			var unchanged bool
			if err = d.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM control.integrations WHERE installation_id=$1)
				AND revoked_at IS NULL FROM control.publisher_identities WHERE id=$2`, ref, replica.ID).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("denied publisher management committed state", err)
			}
		})
	}
}

func TestIntegrationDeploymentPublisherEnrollmentExpiryDuringLockWait(t *testing.T) {
	for _, operation := range []string{"approve", "register", "retry"} {
		t.Run(operation, func(t *testing.T) {
			f := newDeploymentPublicationFixture(t)
			d, now, r := f.d, f.now, f.project
			installation := testInstallation(r, "second", "ecs")
			ref, err := d.RecordVerifiedInstallation(t.Context(), installation, now)
			if err != nil {
				t.Fatal(err)
			}
			proof, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, "delayed", now)
			wantCount := 0
			if operation == "retry" {
				if _, err := d.RegisterIntegrationPublisher(t.Context(), proof, now); err != nil {
					t.Fatal(err)
				}
				wantCount = 1
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err = controlstatedb.New(gate).LockLocalTeamForMutation(ctx, r.TeamID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			at := proof.VerifiedAt.Add(time.Minute - 100*time.Millisecond)
			workers.Go(func() {
				var err error
				if operation == "approve" {
					_, err = d.ApproveIntegration(ctx, r.TeamID, r.ActorID, ref, installation.ApproveBefore.Add(-100*time.Millisecond))
				} else {
					_, err = d.RegisterIntegrationPublisher(ctx, proof, at)
				}
				done <- err
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			waitPastAdmissionDeadline(t, ctx)
			if err = gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			err = awaitIntegrationResult(t, ctx, done)
			want := ErrPublisherIdentity
			if operation == "approve" {
				want = ErrServiceAccess
			}
			if !errors.Is(err, want) {
				t.Fatal("lock wait renewed or admitted expired setup authority", err)
			}
			var unchanged bool
			if err = d.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM control.integrations WHERE installation_id=$1)
				AND (SELECT count(*) FROM control.integration_publishers WHERE integration_id=$2)=$3`, ref, f.host.integration.ID, wantCount).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("expired proof committed an approval or publisher", err)
			}
		})
	}
}
