package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherAllocationRejectsUnrelatedExactServiceEnrollment(t *testing.T) {
	for _, kind := range []string{"namespace", "staged", "assignment"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := publicationEnvironments(t, kind == "assignment")
			d, now, r := f.d, f.now, f.project
			other := f.namespace(t).PublisherIdentity
			id := f.production.Services["web"].ID
			want := ErrProjectManaged
			if kind == "namespace" {
				root := f.namespace(t).PublisherIdentity
				service, err := d.AllocatePublisherService(ctx, root, temporaryRequest(t), now)
				if err != nil {
					t.Fatal(err)
				}
				id, want = service.ID, ErrPublisherIdentity
				if err := d.RevokePublisherGrant(ctx, r.TeamID, root.ID, root.GrantID, r.ActorID, now); err != nil {
					t.Fatal(err)
				}
			} else if kind == "assignment" {
				root := f.host.access(t, d, r, true)
				if _, err := d.GetServiceForPublisher(ctx, id, root.PublisherIdentity, now); err != nil {
					t.Fatal(err)
				}
				if err := d.RevokePublisherIdentity(ctx, r.TeamID, root.ID, r.ActorID, now); err != nil {
					t.Fatal(err)
				}
			}
			q := controlstatedb.New(d.pool)
			member, err := q.GetTeamActorContext(ctx, controlstatedb.GetTeamActorContextParams{TeamID: r.TeamID, IdentityID: r.ActorID})
			if err != nil {
				t.Fatal(err)
			}
			scope := PublisherScope{TeamID: r.TeamID, Kind: "service", ServiceID: id}
			if _, err := d.IssuePublisherEnrollment(ctx, CreatePublisherEnrollmentRequest{
				Scope: scope, Name: "unrelated-exact", Kind: "installed", EditorID: r.ActorID,
				EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: now,
			}); !errors.Is(err, want) {
				t.Fatal("issued independent enrollment", err)
			}
			if _, err := d.CreatePublisherGrant(ctx, CreatePublisherGrantRequest{
				Scope: scope, PublisherIdentityID: other.ID, EditorID: r.ActorID,
				EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: now,
			}); !errors.Is(err, want) {
				t.Fatal("issued independent service grant", err)
			}
			// older control processes could have saved either before this check.
			enrollment := mustOpaqueID(t, opaqueid.PublisherEnrollmentPrefix)
			key := enrollment + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			digest := sha256.Sum256([]byte(key))
			if _, err := q.InsertPublisherEnrollment(ctx, controlstatedb.InsertPublisherEnrollmentParams{
				ID: enrollment, EnrollmentKeyDigest: digest[:], TeamID: r.TeamID, Name: "previous", IdentityKind: "installed",
				GrantKind: "service", ServiceID: text(id), Protocols: []string{"http"}, Ownership: "team",
				CreatedByIdentityID: r.ActorID, CreatedAt: timestamptz(now), ExpiresAt: timestamptz(now.Add(time.Hour)),
			}); err != nil {
				t.Fatal(err)
			}
			public, _, err := publisherproof.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.RedeemPublisherEnrollment(ctx, key, public, now); !errors.Is(err, want) {
				t.Fatal("redeemed historical independent enrollment", err)
			}
			previous := historicalExactHTTPPublisher(t, d, r, id)
			if _, err := d.GetServiceForPublisher(ctx, id, previous, now); !errors.Is(err, ErrServiceAccess) {
				t.Fatal("historical independent grant obtained publication authority", err)
			}
		})
	}
}

// seed rows from a previous writer. current enrollment refuses this scope.
func historicalExactHTTPPublisher(t *testing.T, d *Database, r ApplyProjectConfigurationRequest, id string) PublisherIdentity {
	t.Helper()
	public, _, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, tx)
	scope := servicePublisherScope{teamID: r.TeamID, serviceID: id, protocols: publisherProtocols{"http"}}
	p, err := insertPublisher(t.Context(), controlstatedb.New(tx), scope, "previous", "installed", r.ActorID, "", "team", "", public, nil, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIntegrationPublisherAllocationRejectsUnrelatedExactServiceGrant(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "allocation_exact_grant")
	r := oidcRouteRequest(t, d, now)
	enrollment := publisherEnrollment(t, d, r, PublisherScope{TeamID: r.TeamID, Kind: "namespace", DomainID: r.DomainID}, now)
	public, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	service, err := d.AllocatePublisherService(t.Context(), root, AllocateServiceRequest{Invocation: mustOpaqueID(t, opaqueid.InvocationPrefix), Configuration: ProjectServiceConfiguration{Target: "localhost:3000"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	member, err := controlstatedb.New(d.pool).GetTeamActorContext(t.Context(), controlstatedb.GetTeamActorContextParams{TeamID: r.TeamID, IdentityID: r.ActingIdentityID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreatePublisherGrant(t.Context(), CreatePublisherGrantRequest{
		PublisherIdentityID: root.ID, Scope: PublisherScope{TeamID: r.TeamID, Kind: "service", ServiceID: service.ID},
		EditorID: r.ActingIdentityID, EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: now,
	}); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("human management created a replacement exact-service allocation root", err)
	}
	// simulate a previously persisted exact grant to exercise the SQL fence
	// independently of the creation guard. this is not an allocation code path.
	staleID := mustOpaqueID(t, opaqueid.PublisherGrantPrefix)
	if _, err := controlstatedb.New(d.pool).InsertPublisherGrant(t.Context(), controlstatedb.InsertPublisherGrantParams{
		ID: staleID, PublisherIdentityID: root.ID, CreatedByIdentityID: text(r.ActingIdentityID),
		Kind: "service", ServiceID: text(service.ID), Protocols: []string{"http"}, CreatedAt: timestamptz(now),
	}); err != nil {
		t.Fatal(err)
	}
	stale := root
	stale.GrantID, stale.Scope = staleID, PublisherScope{TeamID: r.TeamID, Kind: "service", ServiceID: service.ID}
	if _, err := d.GetServiceForPublisher(t.Context(), service.ID, stale, now); !errors.Is(err, ErrServiceAccess) {
		t.Fatal("persisted exact grant bypassed the allocation's original root", err)
	}
}

func TestIntegrationDeploymentAllocationDeadlineAfterDeferredConstraints(t *testing.T) {
	testAllocationDeferredDeadline(t, false, true)
}

func TestIntegrationPublisherAllocationDeadlineAfterDeferredConstraints(t *testing.T) {
	testAllocationDeferredDeadline(t, false, false)
}

func TestIntegrationPublisherAllocationDeletionDeadlineAfterDeferredConstraints(t *testing.T) {
	for _, private := range []bool{false, true} {
		name := "public"
		if private {
			name = "connector-only"
		}
		t.Run(name, func(t *testing.T) { testAllocationDeferredDeadline(t, true, private) })
	}
}

func testAllocationDeferredDeadline(t *testing.T, deletion, private bool) {
	t.Helper()
	for _, boundary := range []string{"grant", "caller"} {
		t.Run(boundary, func(t *testing.T) {
			f := newDeploymentPublicationFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			publisher := f.namespace(t).PublisherIdentity
			allocate := func(r AllocateServiceRequest) (ServiceRecord, error) {
				return f.d.AllocatePublisherService(ctx, publisher, r, f.now)
			}
			request := temporaryRequest(t)
			request.Configuration.Public = new(!private)
			deadline := f.now.Add(200 * time.Millisecond)
			if boundary == "caller" {
				request.ExpiresAt = &deadline
			} else if _, err := f.d.pool.Exec(ctx, `UPDATE control.publisher_grants SET expires_at=$2 WHERE id=$1`, publisher.GrantID, deadline); err != nil {
				t.Fatal(err)
			}
			var service ServiceRecord
			if deletion {
				var err error
				service, err = allocate(request)
				if err != nil {
					t.Fatal(err)
				}
			}
			snapshot := func() []byte {
				t.Helper()
				var data []byte
				if err := f.d.pool.QueryRow(ctx, `SELECT jsonb_build_object(
					'services',(SELECT COALESCE(jsonb_agg(to_jsonb(service) ORDER BY service.id),'[]'::jsonb) FROM control.services service WHERE team_id=$1),
					'allocations',(SELECT COALESCE(jsonb_agg(to_jsonb(allocation) ORDER BY allocation.service_id),'[]'::jsonb) FROM control.publisher_namespace_allocations allocation JOIN control.services service ON service.id=allocation.service_id WHERE service.team_id=$1),
					'endpoints',(SELECT COALESCE(jsonb_agg(to_jsonb(endpoint) ORDER BY endpoint.hostname),'[]'::jsonb) FROM control.service_endpoints endpoint JOIN control.services service ON service.id=endpoint.service_id WHERE service.team_id=$1),
					'audit',(SELECT COALESCE(jsonb_agg(to_jsonb(event) ORDER BY event.id),'[]'::jsonb) FROM control.service_audit_events event WHERE team_id=$1))`, f.project.TeamID).Scan(&data); err != nil {
					t.Fatal(err)
				}
				return data
			}
			before := snapshot()
			gate, err := f.d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(7465)`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE CONSTRAINT TRIGGER allocation_deadline_wait AFTER INSERT ON control.publisher_namespace_allocations`
			if deletion {
				trigger = `CREATE CONSTRAINT TRIGGER allocation_deadline_wait AFTER UPDATE ON control.services`
			}
			if _, err = f.d.pool.Exec(ctx, `CREATE FUNCTION control.allocation_deadline_wait() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN PERFORM pg_advisory_xact_lock(7465); RETURN NEW; END $$;
				`+trigger+`
				DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION control.allocation_deadline_wait()`); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			entered := make(chan time.Time, 1)
			workers.Go(func() {
				entered <- time.Now()
				if deletion {
					done <- f.d.DeletePublisherService(ctx, publisher, service.ID, f.now)
					return
				}
				result, err := allocate(request)
				if err != nil && result.ID != "" {
					err = errors.Join(err, errors.New("denied allocation returned a service"))
				}
				done <- err
			})
			waitForPostgresBlock(t, ctx, f.d, int32(gate.Conn().PgConn().PID()), done)
			started := awaitIntegrationResult(t, ctx, entered)
			timer := time.NewTimer(max(0, time.Until(started.Add(250*time.Millisecond))))
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(context.Cause(ctx))
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) && !errors.Is(err, ErrServiceAccess) {
				t.Fatal("deferred constraints extended fixed allocation authority", err)
			}
			if !bytes.Equal(before, snapshot()) {
				t.Fatal("denied deferred allocation changed service, association, endpoint, protected intent, or audit rows")
			}
		})
	}
}
