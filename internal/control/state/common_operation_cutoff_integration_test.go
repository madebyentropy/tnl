package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// use a deferred persistence wait so the operation must check its original
// authority after its last write, not just after acquiring its resource.
func holdCommonPersistence(t *testing.T, ctx context.Context, d *Database, gate pgx.Tx, table string) {
	t.Helper()
	switch table {
	case "previews", "preview_services", "shares", "publisher_enrollments", "publisher_grants", "oidc_assertion_exchanges":
	default:
		t.Fatal("unknown persistence fixture table", table)
	}
	if _, err := d.pool.Exec(ctx, `CREATE FUNCTION control.test_common_persistence() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock_shared(hashtextextended('tnl:test:common-persistence',0));
			RETURN NULL;
		END;
		$$;
		CREATE CONSTRAINT TRIGGER test_common_persistence AFTER INSERT OR UPDATE ON control.`+table+`
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION control.test_common_persistence()`); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('tnl:test:common-persistence',0))`); err != nil {
		t.Fatal(err)
	}
}

func snapshotCommonOperations(t *testing.T, ctx context.Context, d *Database) string {
	t.Helper()
	var result string
	if err := d.pool.QueryRow(ctx, `SELECT jsonb_build_array(
		(SELECT jsonb_agg(row ORDER BY id) FROM control.previews row),
		(SELECT jsonb_agg(row ORDER BY preview_id,service_id) FROM control.preview_services row),
		(SELECT jsonb_agg(row ORDER BY id) FROM control.shares row),
		(SELECT jsonb_agg(row ORDER BY share_id,service_id) FROM control.share_services row),
		(SELECT jsonb_agg(row ORDER BY id) FROM control.publisher_enrollments row),
		(SELECT jsonb_agg(row ORDER BY id) FROM control.publisher_grants row),
		(SELECT jsonb_agg(row ORDER BY id) FROM control.service_audit_events row),
		(SELECT jsonb_agg(row ORDER BY assertion_digest) FROM control.oidc_assertion_exchanges row))::text`).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestIntegrationPreviewAndShareCutoffRollsBackPersistence(t *testing.T) {
	for _, operation := range []string{"preview-create", "preview-add", "preview-access", "share-create", "share-revoke"} {
		for _, cutoff := range []string{"proof-expiry", "cancel"} {
			t.Run(operation+"/"+cutoff, func(t *testing.T) {
				f := newServiceHTTPFixture(t)
				preview := f.preview(t, "cutoff-preview")
				if operation != "preview-add" {
					preview = f.preview(t, "cutoff-preview", f.service)
				}
				request := CreateShareRequest{TeamID: f.project.TeamID, ActingIdentityID: f.project.ActorID,
					IdempotencyKey: "cutoff-share", SecretFingerprint: sha256.Sum256([]byte("cutoff-share")),
					ServiceIDs: []string{f.service.ID}, EntryServiceID: f.service.ID, ExpiresAt: f.now.Add(time.Hour)}
				var share Share
				if operation == "share-revoke" {
					var err error
					share, err = f.database.CreateShare(t.Context(), request, f.now)
					if err != nil {
						t.Fatal(err)
					}
				}
				callers := commonOperationCallers(t, f.database, false)
				caller := callers[0]
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				gate, err := f.database.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackTestTransaction(t, gate)
				table := map[string]string{"preview-create": "previews", "preview-add": "preview_services",
					"preview-access": "previews", "share-create": "shares", "share-revoke": "shares"}[operation]
				holdCommonPersistence(t, ctx, f.database, gate, table)
				before := snapshotCommonOperations(t, ctx, f.database)
				proof := managementActorProof(t, f.database, f.project.ActorID, "cutoff-"+operation, f.now)
				proof.AssertionExpiry = f.now.Add(500 * time.Millisecond)
				started := time.Now()
				call, stop := context.WithCancel(WithServiceActorProof(ctx, proof, proof.Nonce))
				defer stop()
				change := func(ctx context.Context) error {
					switch operation {
					case "preview-create":
						_, err := caller.CreatePreview(ctx, f.project.TeamID, f.project.ActorID, "new-cutoff-preview", f.now)
						return err
					case "preview-add":
						_, err := caller.AddPreviewService(ctx, AddPreviewServiceRequest{PreviewID: preview.ID,
							TeamID: f.project.TeamID, IdentityID: f.project.ActorID, ServiceID: f.service.ID}, f.now)
						return err
					case "preview-access":
						_, err := caller.SetPreviewTeamAccess(ctx, SetPreviewTeamAccessRequest{PreviewID: preview.ID,
							TeamID: f.project.TeamID, IdentityID: f.project.ActorID, Enabled: true}, f.now)
						return err
					case "share-create":
						_, err := caller.CreateShare(ctx, request, f.now)
						return err
					case "share-revoke":
						_, err := caller.RevokeShare(ctx, share.ID, f.project.ActorID, f.now)
						return err
					default:
						return errors.New("unknown cutoff operation")
					}
				}
				workers := newIntegrationWorkers(t, cancel)
				defer workers.stop()
				done := make(chan error, 1)
				workers.Go(func() { done <- change(call) })
				waitForPostgresBlock(t, ctx, f.database, int32(gate.Conn().PgConn().PID()), done)
				if cutoff == "proof-expiry" {
					timer := time.NewTimer(time.Until(started.Add(550 * time.Millisecond)))
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					if err := gate.Rollback(ctx); err != nil {
						t.Fatal(err)
					}
					if err := awaitIntegrationResult(t, ctx, done); !failure.Only(err, ErrControlAuthentication) {
						t.Fatal("expired proof committed after a deferred persistence wait", err)
					}
				} else {
					stop()
					assertPublisherRevocationInterruption(t, awaitIntegrationResult(t, ctx, done), context.Canceled)
					if err := gate.Rollback(ctx); err != nil {
						t.Fatal(err)
					}
				}
				workers.Wait()
				if after := snapshotCommonOperations(t, ctx, f.database); after != before {
					t.Fatal("rejected common operation changed a resource, binding, audit, or assertion")
				}
				fresh := managementActorProof(t, f.database, f.project.ActorID, "cutoff-retry-"+operation, f.now)
				if err := change(WithServiceActorProof(ctx, fresh, fresh.Nonce)); err != nil {
					t.Fatal("rejected common operation leaked its resource or authority locks", err)
				}
			})
		}
	}
}

func TestIntegrationShareRequestConcurrentRetryRetainsFirstRecord(t *testing.T) {
	f := newServiceHTTPFixture(t)
	callers := commonOperationCallers(t, f.database, false)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate, err := f.database.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	request := CreateShareRequest{TeamID: f.project.TeamID, ActingIdentityID: f.project.ActorID,
		IdempotencyKey: "concurrent-share", SecretFingerprint: sha256.Sum256([]byte("concurrent-share")),
		ServiceIDs: []string{f.service.ID}, EntryServiceID: f.service.ID, ExpiresAt: f.now.Add(time.Hour)}
	if err := controlstatedb.New(gate).LockShareRequest(ctx, controlstatedb.LockShareRequestParams{
		CreatedByIdentityID: request.ActingIdentityID, IdempotencyKey: request.IdempotencyKey,
	}); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	results := [2]Share{}
	done := []chan error{make(chan error, 1), make(chan error, 1)}
	for index, caller := range callers {
		workers.Go(func() {
			var err error
			results[index], err = caller.CreateShare(ctx, request, f.now)
			done[index] <- err
		})
		waitForPostgresBlock(t, ctx, f.database, int32(gate.Conn().PgConn().PID()), done[index])
	}
	if err := gate.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	winner := ""
	var unavailable *CredentialDeliveryUnavailable
	for index := range done {
		err := awaitIntegrationResult(t, ctx, done[index])
		if err == nil {
			if winner != "" {
				t.Fatal("concurrent retry issued two secrets")
			}
			winner = results[index].ID
		} else if !errors.As(err, &unavailable) {
			t.Fatal("concurrent retry lost its canonical delivery result", err)
		}
	}
	workers.Wait()
	if unavailable == nil || winner == "" || unavailable.ResourceID != winner {
		t.Fatal("concurrent retry did not identify the committed first record")
	}
	var count int
	if err := f.database.pool.QueryRow(ctx, `SELECT count(*) FROM control.shares WHERE created_by_identity_id=$1 AND idempotency_key=$2`,
		request.ActingIdentityID, request.IdempotencyKey).Scan(&count); err != nil || count != 1 {
		t.Fatal("concurrent share retry changed the durable request count", count, err)
	}
}

func TestIntegrationPublisherScopeIssuanceRechecksCompanyDeadline(t *testing.T) {
	for _, operation := range []string{"enrollment", "grant"} {
		t.Run(operation, func(t *testing.T) {
			f := newReservationWaitFixture(t, false)
			service, err := f.create(f.ctx, "scope-cutoff")
			if err != nil {
				t.Fatal(err)
			}
			q := controlstatedb.New(f.d.pool)
			member, err := q.GetTeamActorContext(f.ctx,
				controlstatedb.GetTeamActorContextParams{TeamID: f.team, IdentityID: f.member.IdentityID})
			if err != nil {
				t.Fatal(err)
			}
			var publisher PublisherIdentity
			if operation == "grant" {
				enrollment, err := f.d.IssuePublisherEnrollment(f.ctx, CreatePublisherEnrollmentRequest{
					Scope: PublisherScope{TeamID: f.team, Kind: "namespace", DomainID: f.placement.DomainID},
					Name:  "scope-cutoff", Kind: "installed", EditorID: f.member.IdentityID,
					EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: f.now})
				if err != nil {
					t.Fatal(err)
				}
				public, _, err := publisherproof.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				publisher, err = f.d.RedeemPublisherEnrollment(f.ctx, enrollment.Key, public, f.now)
				if err != nil {
					t.Fatal(err)
				}
			}
			callers := commonOperationCallers(t, f.d, false)
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			gate, err := f.d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			table := "publisher_enrollments"
			if operation == "grant" {
				table = "publisher_grants"
			}
			holdCommonPersistence(t, ctx, f.d, gate, table)
			before := snapshotCommonOperations(t, ctx, f.d)
			until := time.Now().Add(time.Second)
			if _, err := f.d.pool.Exec(ctx, `UPDATE control.company_session_contexts SET expires_at=$2 WHERE session_id=$1`,
				f.principal.SessionID, until); err != nil {
				t.Fatal(err)
			}
			entered := time.Now()
			change := func() error {
				scope := PublisherScope{TeamID: f.team, Kind: "service", ServiceID: service.ID}
				if operation == "enrollment" {
					_, err := callers[0].IssuePublisherEnrollment(ctx, CreatePublisherEnrollmentRequest{
						Scope: scope, Name: "scope-cutoff", Kind: "installed", EditorID: f.member.IdentityID,
						EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: entered})
					return err
				}
				_, err := callers[0].CreatePublisherGrant(ctx, CreatePublisherGrantRequest{
					PublisherIdentityID: publisher.ID, Scope: scope, EditorID: f.member.IdentityID,
					EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: entered})
				return err
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() { done <- change() })
			waitForPostgresBlock(t, ctx, f.d, int32(gate.Conn().PgConn().PID()), done)
			timer := time.NewTimer(time.Until(until.Add(20 * time.Millisecond)))
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err := gate.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); !failure.Only(err, ErrPublisherIdentity) {
				t.Fatal("scope issuance ignored the editor's original company deadline", err)
			}
			workers.Wait()
			if after := snapshotCommonOperations(t, ctx, f.d); after != before {
				t.Fatal("expired scope issuance left a grant, enrollment, binding, or audit record")
			}
			var saved time.Time
			if err := f.d.pool.QueryRow(ctx, `SELECT expires_at FROM control.company_session_contexts WHERE session_id=$1`,
				f.principal.SessionID).Scan(&saved); err != nil || !saved.Equal(until.Truncate(time.Microsecond)) {
				t.Fatal("scope issuance changed the editor's fixed company deadline", err)
			}
		})
	}
}

func TestIntegrationCommonOperationsRecheckRemovedMembership(t *testing.T) {
	for _, operation := range []string{"preview-create", "preview-add", "preview-access", "share-create", "share-revoke", "enrollment", "grant"} {
		t.Run(operation, func(t *testing.T) {
			f := newServiceManagementFixture(t)
			d, actor := f.d, f.member.IdentityID
			preview, err := d.CreatePreview(t.Context(), f.team, actor, "membership-preview", f.now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.AddPreviewService(t.Context(), AddPreviewServiceRequest{
				PreviewID: preview.ID, TeamID: f.team, IdentityID: actor, ServiceID: f.local.ID}, f.now); err != nil {
				t.Fatal(err)
			}
			request := CreateShareRequest{TeamID: f.team, ActingIdentityID: actor,
				IdempotencyKey: "membership-share", SecretFingerprint: sha256.Sum256([]byte("membership-share")),
				ServiceIDs: []string{f.local.ID}, EntryServiceID: f.local.ID, ExpiresAt: f.now.Add(time.Hour)}
			var share Share
			if operation == "share-revoke" {
				share, err = d.CreateShare(t.Context(), request, f.now)
				if err != nil {
					t.Fatal(err)
				}
			}
			member, err := controlstatedb.New(d.pool).GetTeamActorContext(t.Context(),
				controlstatedb.GetTeamActorContextParams{TeamID: f.team, IdentityID: actor})
			if err != nil {
				t.Fatal(err)
			}
			callers := commonOperationCallers(t, d, false)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err := controlstatedb.New(gate).LockLocalTeamForMutation(ctx, f.team); err != nil {
				t.Fatal(err)
			}
			before := snapshotCommonOperations(t, ctx, d)
			change := func() error {
				caller := callers[0]
				scope := PublisherScope{TeamID: f.team, Kind: "service", ServiceID: f.local.ID}
				switch operation {
				case "preview-create":
					_, err := caller.CreatePreview(ctx, f.team, actor, "new-membership-preview", f.now)
					return err
				case "preview-add":
					_, err := caller.AddPreviewService(ctx, AddPreviewServiceRequest{
						PreviewID: preview.ID, TeamID: f.team, IdentityID: actor, ServiceID: f.local.ID}, f.now)
					return err
				case "preview-access":
					_, err := caller.SetPreviewTeamAccess(ctx, SetPreviewTeamAccessRequest{
						PreviewID: preview.ID, TeamID: f.team, IdentityID: actor, Enabled: true}, f.now)
					return err
				case "share-create":
					_, err := caller.CreateShare(ctx, request, f.now)
					return err
				case "share-revoke":
					_, err := caller.RevokeShare(ctx, share.ID, actor, f.now)
					return err
				case "enrollment":
					_, err := caller.IssuePublisherEnrollment(ctx, CreatePublisherEnrollmentRequest{
						Scope: scope, Name: "membership-cutoff", Kind: "installed", EditorID: actor,
						EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: f.now})
					return err
				default:
					_, err := caller.CreatePublisherGrant(ctx, CreatePublisherGrantRequest{
						PublisherIdentityID: f.publisher.ID, Scope: scope, EditorID: actor,
						EditorMembershipID: member.ActorMembershipID, PolicyRevision: uint64(member.PolicyRevision), Now: f.now})
					return err
				}
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() { done <- change() })
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			if _, err := gate.Exec(ctx, `UPDATE control.team_memberships SET removed_at=$2,removed_by_identity_id=$3 WHERE id=$1`,
				member.ActorMembershipID, f.now, f.owner); err != nil {
				t.Fatal(err)
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			err = awaitIntegrationResult(t, ctx, done)
			if !failure.OnlyAny(err, ErrServiceAccess, ErrAuthorityAccess, ErrPublisherIdentity) {
				t.Fatal("common operation used membership removed during its authority wait", err)
			}
			workers.Wait()
			if after := snapshotCommonOperations(t, ctx, d); after != before {
				t.Fatal("removed membership changed a resource, binding, grant, or audit")
			}
		})
	}
}
