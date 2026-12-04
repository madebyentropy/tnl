package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/control/storagekey"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/credentials"
)

// these column lists and the UPSERT are valid on schema 9. prepare and execute
// them there, then retain that exact runtime backend and its existing grants.
const commonCompanyPreviousSource = `INSERT INTO control.identity_connections
    (id,team_id,issuer,source_id,admission,state,revision,provisioning_digest,setup_digest,
     setup_expires_at,activated_at,created_by_identity_id,created_at,updated_at)
    VALUES($1,$2,'https://company-migration.example','directory','approval','active',1,$3,$3,$4,$5,$6,$5,$5)`

const commonCompanyPreviousEligibility = `INSERT INTO control.company_eligibility
    (identity_connection_id,team_id,identity_id,subject,connection_revision,revision,eligible,valid_until,request_digest,updated_at)
    VALUES($1,$2,$3,$4,1,$5,$6,$7,$8,$9)
    ON CONFLICT(identity_connection_id,identity_id) DO UPDATE SET
    connection_revision=EXCLUDED.connection_revision,revision=EXCLUDED.revision,
    eligible=EXCLUDED.eligible,valid_until=EXCLUDED.valid_until,request_digest=EXCLUDED.request_digest,
    updated_at=EXCLUDED.updated_at,expiration_notified_at=NULL`

const commonCompanyPreviousProof = `INSERT INTO control.company_session_contexts
    (session_id,team_id,identity_connection_id,connection_revision,subject,authenticated_at,expires_at)
    VALUES($1,$2,$3,1,$4,$5,$6)`

const commonCompanyPreviousCredential = `UPDATE control.identity_connections
    SET provisioning_digest=$2,updated_at=$3 WHERE id=$1`

const commonCompanyPreviousSession = `INSERT INTO control.control_sessions
    (id,identity_id,access_token_id,access_token_digest,access_expires_at,refresh_token_id,
     refresh_token_digest,retry_secret_ciphertext,retry_secret_storage_key_id,refresh_expires_at,created_at,last_refreshed_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`

const commonCompanyPreviousAuthority = `SELECT
    control.active_membership($1,clock_timestamp()),
    control.company_subject_session_authorized($2,$3,$4,clock_timestamp())`

type commonCompanyMigrationFixture struct {
	now                                               time.Time
	team, service, owner, member, visitor, membership string
	connection                                        controlstatedb.ControlIdentityConnection
	ownerSession, memberSession, otherSession         ControlSession
	ownerRetry                                        [32]byte
	provisioning                                      string
	before                                            string
}

func prepareCommonCompanyMigration(t *testing.T, ctx context.Context, owner *sql.DB, previous *pgxpool.Pool, seed commonOperationMigrationSeed) commonCompanyMigrationFixture {
	t.Helper()
	f := commonCompanyMigrationFixture{
		now: seed.now, team: mustOpaqueID(t, opaqueid.TeamPrefix), service: mustOpaqueID(t, opaqueid.ServicePrefix),
		owner: mustOpaqueID(t, opaqueid.IdentityPrefix), member: mustOpaqueID(t, opaqueid.IdentityPrefix),
		visitor: mustOpaqueID(t, opaqueid.IdentityPrefix), membership: mustOpaqueID(t, opaqueid.MembershipPrefix),
	}
	f.connection = controlstatedb.ControlIdentityConnection{
		ID: mustOpaqueID(t, "icn_"), TeamID: f.team, Revision: 1,
	}
	ownerMember := mustOpaqueID(t, opaqueid.MembershipPrefix)
	ownerSlug, memberSlug := mustOpaqueID(t, opaqueid.SlugReservationPrefix), mustOpaqueID(t, opaqueid.SlugReservationPrefix)
	// a separate team and people keep company reductions out of the namespace
	// fixture's saved identity/team/service snapshot. the ready domain is shared.
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO control.identities(id,kind,display_name,created_at,updated_at)
		    VALUES($1,'authority','Company owner',$4,$4),($2,'authority','Company member',$4,$4),($3,'authority','Company visitor',$4,$4)`,
			[]any{f.owner, f.member, f.visitor, f.now}},
		{`INSERT INTO control.managed_label_reservations(label,created_at)
		    VALUES('common-company',$1),('common-company-owner',$1),('common-company-member',$1)`, []any{f.now}},
		{`INSERT INTO control.teams(id,kind,display_name,managed_label,created_by_identity_id,company_sign_in_required,default_domain_id,created_at,updated_at)
		    VALUES($1,'organization','common-company','common-company',$2,true,$3,$4,$4)`, []any{f.team, f.owner, seed.domain, f.now}},
		{`INSERT INTO control.member_slug_reservations(id,team_id,member_slug,state,reserved_by_identity_id,created_at,activated_at)
		    VALUES($1,$3,'owner','active',$4,$6,$6),($2,$3,'member','active',$5,$6,$6)`,
			[]any{ownerSlug, memberSlug, f.team, f.owner, f.member, f.now}},
		{`INSERT INTO control.team_memberships(id,team_id,identity_id,slug_reservation_id,managed_label,role,authority_revision,personal_account_exception,created_at,updated_at)
		    VALUES($1,$3,$4,$6,'common-company-owner','owner',1,true,$8,$8),
		          ($2,$3,$5,$7,'common-company-member','member',1,false,$8,$8)`,
			[]any{ownerMember, f.membership, f.team, f.owner, f.member, ownerSlug, memberSlug, f.now}},
		{`INSERT INTO control.services(id,team_id,name,protocol,domain_id,created_by_identity_id,idempotency_key,request_digest,created_at,updated_at)
		    VALUES($1,$2,'company-before-migration','tcp',$3,$4,'company-before-migration',sha256('company-before-migration'::bytea),$5,$5)`,
			[]any{f.service, f.team, seed.domain, f.owner, f.now}},
		{`INSERT INTO control.visitor_grants(id,service_id,team_id,kind,identity_id,created_by_identity_id,idempotency_key,request_digest,created_at)
		    VALUES($1,$2,$3,'identity',$4,$5,'company-visitor',sha256('company-visitor'::bytea),$6)`,
			[]any{mustOpaqueID(t, opaqueid.ServiceGrantPrefix), f.service, f.team, f.visitor, f.owner, f.now}},
	} {
		if _, err := owner.ExecContext(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("populate company authority on the previous schema", err)
		}
	}
	connection, err := previous.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct{ name, query string }{
		{"common_company_source", commonCompanyPreviousSource},
		{"common_company_eligibility", commonCompanyPreviousEligibility},
		{"common_company_proof", commonCompanyPreviousProof},
		{"common_company_credential", commonCompanyPreviousCredential},
		{"common_company_session", commonCompanyPreviousSession},
		{"common_company_authority", commonCompanyPreviousAuthority},
	} {
		if _, err := connection.Conn().Prepare(ctx, statement.name, statement.query); err != nil {
			connection.Release()
			t.Fatal("prepare previous company statements", err)
		}
	}
	connection.Release()
	f.provisioning, err = companyRandom()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(f.provisioning))
	if _, err := previous.Exec(ctx, "common_company_source", f.connection.ID, f.team, digest[:], f.now.Add(15*time.Minute), f.now, f.owner); err != nil {
		t.Fatal("previous prepared active-source INSERT", err)
	}
	f.oldEligibility(t, ctx, previous, f.member, 1, true, f.now.Add(4*time.Hour), f.now)
	f.ownerSession, f.ownerRetry = f.seedSession(t, ctx, previous, f.owner)
	f.memberSession, _ = f.seedSession(t, ctx, previous, f.member)
	f.otherSession, _ = f.seedSession(t, ctx, previous, f.member)
	if _, err := previous.Exec(ctx, "common_company_proof", f.memberSession.SessionID, f.team, f.connection.ID, "directory/"+f.member, f.now, f.now.Add(time.Hour)); err != nil {
		t.Fatal("previous prepared company-proof INSERT", err)
	}
	if _, err := previous.Exec(ctx, "common_company_credential", f.connection.ID, digest[:], f.now); err != nil {
		t.Fatal("previous prepared credential UPDATE", err)
	}
	f.assertAuthority(t, ctx, previous, true)
	f.before = f.snapshot(t, ctx, previous)
	return f
}

func (f commonCompanyMigrationFixture) seedSession(t *testing.T, ctx context.Context, previous *pgxpool.Pool, identity string) (ControlSession, [32]byte) {
	t.Helper()
	key, err := storagekey.New(testStorageKey, "")
	if err != nil {
		t.Fatal(err)
	}
	session := ControlSession{SessionID: mustOpaqueID(t, opaqueid.ControlSessionPrefix), AccessExpiresAt: f.now.Add(time.Hour), RefreshExpiresAt: f.now.Add(24 * time.Hour)}
	access, accessID, accessDigest, err := credentials.NewAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	refresh, refreshID, refreshDigest, err := credentials.NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	var retry [32]byte
	if _, err := rand.Read(retry[:]); err != nil {
		t.Fatal(err)
	}
	sealed, err := key.Seal(controlSessionRetrySecretContext(session.SessionID), retry[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := previous.Exec(ctx, "common_company_session", session.SessionID, identity, accessID.String(), accessDigest[:],
		session.AccessExpiresAt, refreshID.String(), refreshDigest[:], sealed, key.CurrentID(), session.RefreshExpiresAt, f.now); err != nil {
		t.Fatal("previous prepared control-session INSERT", err)
	}
	session.AccessToken, session.RefreshToken = access, refresh
	return session, retry
}

func (f commonCompanyMigrationFixture) oldEligibility(t *testing.T, ctx context.Context, previous *pgxpool.Pool, identity string, revision int64, eligible bool, until, updated time.Time) {
	t.Helper()
	// previous writers excluded authority mutations before touching eligibility.
	tx, err := previous.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, tx)
	if _, err := controlstatedb.New(tx).LockLocalTeamForMutation(ctx, f.team); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("previous-company-eligibility"))
	if _, err := tx.Exec(ctx, "common_company_eligibility", f.connection.ID, f.team, identity, "directory/"+identity, revision, eligible, until, digest[:], updated); err != nil {
		t.Fatal("previous prepared eligibility INSERT/UPSERT", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func (f commonCompanyMigrationFixture) assertAuthority(t *testing.T, ctx context.Context, previous *pgxpool.Pool, want bool) {
	t.Helper()
	var member, session bool
	if err := previous.QueryRow(ctx, "common_company_authority", f.membership, f.team, f.member, f.memberSession.SessionID).Scan(&member, &session); err != nil || member != want || session != want {
		t.Fatal("previous prepared company authority changed", member, session, want, err)
	}
}

func (f commonCompanyMigrationFixture) snapshot(t *testing.T, ctx context.Context, previous *pgxpool.Pool) string {
	t.Helper()
	var result string
	if err := previous.QueryRow(ctx, `SELECT jsonb_build_array(
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM control.identities r WHERE id=ANY($1::text[])),
	    (SELECT to_jsonb(r) FROM control.teams r WHERE id=$2),
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM control.team_memberships r WHERE team_id=$2),
	    (SELECT to_jsonb(r)-'target_security' FROM control.services r WHERE id=$3),
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM control.visitor_grants r WHERE service_id=$3),
	    (SELECT to_jsonb(r) FROM control.identity_connections r WHERE id=$4),
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY identity_id) FROM control.company_eligibility r WHERE identity_connection_id=$4),
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY session_id) FROM control.company_session_contexts r WHERE team_id=$2),
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM control.control_sessions r WHERE identity_id=ANY($1::text[])),
	    (SELECT to_jsonb(r) FROM control.visitor_policies r WHERE resource_id=$3))::text`,
		[]string{f.owner, f.member, f.visitor}, f.team, f.service, f.connection.ID).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f commonCompanyMigrationFixture) assertPreserved(t *testing.T, ctx context.Context, previous *pgxpool.Pool) {
	t.Helper()
	if after := f.snapshot(t, ctx, previous); after != f.before {
		t.Fatal("migration changed populated company authority, encrypted credentials, or original deadlines")
	}
	f.assertAuthority(t, ctx, previous, true)
}

func (f commonCompanyMigrationFixture) assertRuntimeAuthority(t *testing.T, ctx context.Context, database *Database) (ControlPrincipal, ControlPrincipal) {
	t.Helper()
	owner, err := database.AuthenticateAccessToken(ctx, f.ownerSession.AccessToken, f.now)
	if err != nil || owner.IdentityID != f.owner || owner.SessionID != f.ownerSession.SessionID || owner.RetrySecret != f.ownerRetry || !owner.RefreshExpiresAt.Equal(f.ownerSession.RefreshExpiresAt) {
		t.Fatal("saved pre-migration owner credential cannot authenticate/decrypt", err)
	}
	member, err := database.AuthenticateAccessToken(ctx, f.memberSession.AccessToken, f.now)
	if err != nil || member.IdentityID != f.member || member.SessionID != f.memberSession.SessionID || !member.RefreshExpiresAt.Equal(f.memberSession.RefreshExpiresAt) {
		t.Fatal("saved pre-migration member credential cannot authenticate", err)
	}
	if err := database.AuthorizeTeamSession(ctx, member, f.team, f.now); err != nil {
		t.Fatal("saved company proof lost current authority", err)
	}
	return owner, member
}

func (f commonCompanyMigrationFixture) exercise(t *testing.T, ctx context.Context, previous *pgxpool.Pool, database *Database) {
	t.Helper()
	f.assertPreserved(t, ctx, previous)
	owner, member := f.assertRuntimeAuthority(t, ctx, database)
	policy := companyPolicySQLFixture{d: database, now: f.now, team: f.team, service: f.service,
		person: f.member, session: f.memberSession.SessionID, otherSession: f.otherSession.SessionID, connection: f.connection}
	before := policy.policy(t)
	request := ProvisionCompanyEligibilityRequest{TeamID: f.team, IdentityConnectionID: f.connection.ID, ConnectionRevision: 1,
		IdentityID: f.member, Subject: "directory/" + f.member, Revision: 2, Eligible: true, ValidUntil: f.now.Add(5 * time.Hour)}
	if err := database.ProvisionCompanyEligibility(ctx, f.provisioning, request, f.now); err != nil {
		t.Fatal("saved source credential cannot perform the new refresh operation", err)
	}
	rotated, err := database.RotateCompanyProvisioningToken(ctx, owner, f.team, f.connection.ID, 1, f.now)
	if err != nil || rotated.Revision != 1 {
		t.Fatal("new runtime cannot rotate the retained source credential", err)
	}
	request.Revision, request.ValidUntil = 3, f.now.Add(6*time.Hour)
	if err := database.ProvisionCompanyEligibility(ctx, f.provisioning, request, f.now); !failure.Only(err, ErrAuthorityAccess) {
		t.Fatal("rotation left the saved old credential usable or hid cleanup failure", err)
	}
	if err := database.ProvisionCompanyEligibility(ctx, rotated.ProvisioningToken, request, f.now); err != nil {
		t.Fatal("rotated credential cannot perform an unchanged refresh", err)
	}
	if after := policy.policy(t); after != before || !policy.allowed(t, f.memberSession.SessionID) {
		t.Fatal("new nonreducing refresh/rotation rewrote live service policy", before, after)
	}
	// the old prepared UPSERT still removes current authority after migration.
	f.oldEligibility(t, ctx, previous, f.member, 4, false, f.now.Add(6*time.Hour), f.now)
	if after := policy.policy(t); after <= before {
		t.Fatal("previous prepared reduction did not invalidate service policy", before, after)
	}
	f.assertAuthority(t, ctx, previous, false)
	if err := database.AuthorizeTeamSession(ctx, member, f.team, f.now); !failure.Only(err, ErrAuthorityAccess) {
		t.Fatal("new runtime ignored the previous writer's reduction", err)
	}
	f.oldEligibility(t, ctx, previous, f.member, 5, true, f.now.Add(-time.Minute), f.now.Add(-2*time.Hour))
	before = policy.policy(t)
	f.oldEligibility(t, ctx, previous, f.member, 6, true, f.now.Add(7*time.Hour), f.now.Add(-2*time.Hour))
	if after := policy.policy(t); after <= before {
		t.Fatal("previous stale timestamp hid actual reactivation", before, after)
	}
	f.assertAuthority(t, ctx, previous, true)
	before = policy.policy(t)
	f.oldEligibility(t, ctx, previous, f.member, 7, true, f.now.Add(9*time.Hour), f.now.Add(8*time.Hour))
	previousToken, err := companyRandom()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(previousToken))
	if _, err := previous.Exec(ctx, "common_company_credential", f.connection.ID, digest[:], f.now); err != nil {
		t.Fatal("previous prepared credential UPDATE stopped working", err)
	}
	request.Revision, request.ValidUntil = 8, f.now.Add(10*time.Hour)
	if err := database.ProvisionCompanyEligibility(ctx, rotated.ProvisioningToken, request, f.now); !failure.Only(err, ErrAuthorityAccess) {
		t.Fatal("previous writer's rotation left the replaced token usable", err)
	}
	if err := database.ProvisionCompanyEligibility(ctx, previousToken, request, f.now); err != nil {
		t.Fatal("new runtime cannot use the previous writer's new credential", err)
	}
	if policy.allowed(t, f.otherSession.SessionID) {
		t.Fatal("company authority leaked into a proof-less old session")
	}
	if _, err := previous.Exec(ctx, "common_company_proof", f.otherSession.SessionID, f.team, f.connection.ID, "directory/"+f.member, f.now, f.now.Add(time.Hour)); err != nil {
		t.Fatal("previous prepared proof INSERT stopped working", err)
	}
	if after := policy.policy(t); after != before || !policy.allowed(t, f.otherSession.SessionID) {
		t.Fatal("old nonreducing writes changed sibling policy or failed their exact session", before, after)
	}
	var visitorAllowed bool
	if err := previous.QueryRow(ctx, `SELECT control.company_subject_session_authorized($1,$2,'',clock_timestamp())`, f.team, f.visitor).Scan(&visitorAllowed); err != nil || !visitorAllowed {
		t.Fatal("saved explicit grant did not begin without company history", visitorAllowed, err)
	}
	before = policy.policy(t)
	f.oldEligibility(t, ctx, previous, f.visitor, 1, false, f.now.Add(time.Hour), f.now)
	if after := policy.policy(t); after <= before {
		t.Fatal("previous first-negative INSERT lost historical-authority invalidation", before, after)
	}
	if err := previous.QueryRow(ctx, `SELECT control.company_subject_session_authorized($1,$2,'',clock_timestamp())`, f.team, f.visitor).Scan(&visitorAllowed); err != nil || visitorAllowed {
		t.Fatal("negative source history did not constrain the saved explicit grant", visitorAllowed, err)
	}
	var deadline time.Time
	if err := previous.QueryRow(ctx, `SELECT control.company_subject_deadline($1,$2,$3,clock_timestamp())`, f.team, f.member, f.memberSession.SessionID).Scan(&deadline); err != nil || !deadline.Equal(f.now.Add(time.Hour)) {
		t.Fatal("old/new refreshes slid the original company authentication deadline", deadline, err)
	}
	// reuse the pre-migration prepared active INSERT without disturbing the
	// retained source/proofs. rollback must also discard policy invalidation.
	before = policy.policy(t)
	tx, err := previous.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, tx)
	if _, err := controlstatedb.New(tx).LockLocalTeamForMutation(ctx, f.team); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE control.identity_connections SET state='retired' WHERE id=$1`, f.connection.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "common_company_source", mustOpaqueID(t, "icn_"), f.team, digest[:], f.now.Add(15*time.Minute), f.now, f.owner); err != nil {
		t.Fatal("previous prepared active-source INSERT stopped working", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if after := policy.policy(t); after != before {
		t.Fatal("rolled-back old source replacement changed durable policy", before, after)
	}
	f.assertAuthority(t, ctx, previous, true)
}

// call only in the prior-11 case immediately before the successful migration.
// an old runtime table lock must produce migration 12's own bounded lock timeout,
// not a test cancellation or a partially recorded schema-12 history entry.
func (f commonCompanyMigrationFixture) assertDDLTimeout(t *testing.T, parent context.Context, previous *pgxpool.Pool, directURL string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	if version, err := readSchemaVersion(ctx, previous); err != nil || version != 11 {
		t.Fatal("DDL timeout proof must start directly before migration 12", version, err)
	}
	gate, err := previous.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := gate.Exec(ctx, `LOCK TABLE control.identity_connections IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := Migrate(ctx, directURL); !errors.As(err, &pgErr) || pgErr.Code != "55P03" || !failure.Only(err, pgErr) {
		t.Fatal("migration 12 did not enforce its bounded DDL lock timeout", err)
	}
	if err := gate.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if version, err := readSchemaVersion(ctx, previous); err != nil || version != 11 {
		t.Fatal("timed-out migration partially published schema 12", version, err)
	}
	f.assertPreserved(t, ctx, previous)
}
