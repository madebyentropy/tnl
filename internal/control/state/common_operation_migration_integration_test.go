package state

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/pressly/goose/v3"
)

// retain previous INSERT column lists and prepared statements, not a second
// implementation of the new Go claim fences.
const commonPreviousNamespaceInsert = `INSERT INTO control.service_namespace_claims
    (namespace,local_source_key,owner_team_id,domain_id,created_at) VALUES($1,$2,$3,$4,$5)`

const commonPreviousEndpointInsert = `INSERT INTO control.service_endpoints
    (hostname,service_id,local_source_key,domain_id,namespace,ingress_pool_id,public,dns_automation,dns_state,created_at)
    VALUES($1,$2,$3,$4,$1,'ingress-a',false,false,'unmanaged',$5)`

const commonPreviousServiceRead = `SELECT name,request_digest FROM control.services WHERE id=$1`

func TestIntegrationCommonOperationMigrationRuntimeOverlap(t *testing.T) {
	for _, prior := range []int64{9, 10, 11} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			checkCommonOperationMigrationRuntimeOverlap(t, prior)
		})
	}
}

func checkCommonOperationMigrationRuntimeOverlap(t *testing.T, prior int64) {
	t.Helper()
	directURL := newDisposableControlStateDatabaseURL(t, "common_operation_migration")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	if minimumSchemaVersion < 12 {
		t.Fatal("this proof requires the combined common-operation migration")
	}
	config, err := parseDirectConfig(directURL)
	if err != nil {
		t.Fatal(err)
	}
	owner := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = owner.Close() })
	if err := ensureMigrationLock(ctx, owner); err != nil {
		t.Fatal(err)
	}
	files, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, owner, files,
		goose.WithTableName(versionTable), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, prior); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	seed := seedCommonOperationMigration(t, ctx, owner, now)
	runtimeURL := rollingMigrationRuntimeURL(t, owner, directURL, config.Database+"_runtime")
	role := pgx.Identifier{config.Database + "_runtime"}.Sanitize()
	// use existing runtime grants only. private publication queues stay private,
	// and the role receives neither migration ownership nor future default grants.
	if _, err := owner.ExecContext(ctx, `REVOKE ALL ON control.pending_change_publications FROM `+role); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ExecContext(ctx, `REVOKE INSERT,UPDATE,DELETE ON control.read_dependency_versions FROM `+role); err != nil {
		t.Fatal(err)
	}
	poolConfig, err := pgxpool.ParseConfig(runtimeURL)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.MaxConns = 1
	previous, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	connection, err := previous.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pid := connection.Conn().PgConn().PID()
	for _, statement := range []struct{ name, query string }{
		{"common_previous_claim", commonPreviousNamespaceInsert},
		{"common_previous_endpoint", commonPreviousEndpointInsert},
		{"common_previous_read", commonPreviousServiceRead},
	} {
		if _, err := connection.Conn().Prepare(ctx, statement.name, statement.query); err != nil {
			connection.Release()
			t.Fatal(err)
		}
	}
	connection.Release()
	company := prepareCommonCompanyMigration(t, ctx, owner, previous, seed)
	// populate both old writer shapes before migration, using the login role and
	// the same prepared backend that remains open through the upgrade.
	if _, err := previous.Exec(ctx, "common_previous_claim", "legacy.common.example.test",
		"legacy-owner", seed.team, seed.domain, now); err != nil {
		t.Fatal(err)
	}
	if _, err := previous.Exec(ctx, "common_previous_endpoint", "legacy.common.example.test",
		seed.services[0], "legacy-owner", seed.domain, now); err != nil {
		t.Fatal(err)
	}
	assertCommonPreviousServiceRead(t, ctx, previous, seed.services[0])
	if version, err := readSchemaVersion(ctx, previous); err != nil || version != prior {
		t.Fatal("old prepared fixture has the wrong populated schema", version, err)
	}
	var layout bool
	if err := previous.QueryRow(ctx, schemaLayoutQuery).Scan(&layout); err != nil || !layout {
		t.Fatal("previous serving baseline is not ready", layout, err)
	}
	rejected, err := Open(ctx, runtimeURL, testStorageKey, "", naming.ManagedURLModeGenerated)
	if rejected != nil {
		rejected.Close()
	}
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("incompatible database schema version %d", prior)) {
		t.Fatal("new serving process accepted the unmigrated database", err)
	}
	before := commonOperationMigrationSnapshot(t, ctx, previous, seed)
	const priorHistoryQuery = `SELECT jsonb_agg(v ORDER BY id)::text FROM control.goose_db_version v WHERE version_id<=$1`
	var priorHistory string
	if err := previous.QueryRow(ctx, priorHistoryQuery, prior).Scan(&priorHistory); err != nil {
		t.Fatal(err)
	}
	connections := previous.Stat().NewConnsCount()
	if prior == 11 {
		company.assertDDLTimeout(t, ctx, previous, directURL)
	}
	if err := Migrate(ctx, directURL); err != nil {
		t.Fatal(err)
	}
	if version, err := readSchemaVersion(ctx, previous); err != nil || version != minimumSchemaVersion {
		t.Fatal("migration did not record the required schema", version, err)
	}
	company.assertPreserved(t, ctx, previous)
	if after := commonOperationMigrationSnapshot(t, ctx, previous, seed); after != before {
		t.Fatal("migration changed populated service, namespace, endpoint, or credential data")
	}
	var retainedHistory string
	if err := previous.QueryRow(ctx, priorHistoryQuery, prior).Scan(&retainedHistory); err != nil || retainedHistory != priorHistory {
		t.Fatal("migration changed the populated previous schema history", err)
	}
	if err := previous.QueryRow(ctx, schemaLayoutQuery).Scan(&layout); err != nil || !layout {
		t.Fatal("migration broke the previous pool's serving baseline", layout, err)
	}
	assertCommonPreviousServiceRead(t, ctx, previous, seed.services[0])
	if _, err := previous.Exec(ctx, "common_previous_claim", "after.common.example.test",
		"after-owner", seed.team, seed.domain, now); err != nil {
		t.Fatal("previous prepared namespace INSERT stopped working", err)
	}
	if _, err := previous.Exec(ctx, "common_previous_endpoint", "after.common.example.test",
		seed.services[1], "after-owner", seed.domain, now); err != nil {
		t.Fatal("previous prepared endpoint INSERT stopped working", err)
	}
	database, err := Open(ctx, runtimeURL, testStorageKey, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.Readiness(ctx); err != nil {
		t.Fatal("migrated runtime is not ready", err)
	}
	var migrationAuthority, queueAccess bool
	if err := database.pool.QueryRow(ctx, `SELECT
	    has_schema_privilege(current_user,'control','CREATE') OR current_user=$1,
	    has_table_privilege(current_user,'control.pending_change_publications','SELECT,INSERT,UPDATE,DELETE')`,
		config.User).Scan(&migrationAuthority, &queueAccess); err != nil || migrationAuthority || queueAccess {
		t.Fatal("workload did not use the restricted runtime login", migrationAuthority, queueAccess, err)
	}
	company.exercise(t, ctx, previous, database)
	// reuse the parent/child, rollback, and sibling invariants from the namespace
	// suite, adding the missing populated upgrade and old prepared writer boundary.
	for _, shape := range []string{"claim", "endpoint"} {
		for _, previousHolds := range []bool{false, true} {
			for _, commit := range []bool{false, true} {
				name := fmt.Sprintf("%s/previous-holder=%t/commit=%t", shape, previousHolds, commit)
				t.Run(name, func(t *testing.T) {
					checkCommonMigrationClaimOverlap(t, ctx, database, previous, seed, shape, previousHolds, commit)
				})
			}
		}
	}
	// the migration preserves the classical key but cannot authenticate it.
	// only explicit owner-authorized replacement restores the same exact grant.
	if _, err := publisherproof.Sign(seed.publisher.ID, seed.publisher.KeyID, seed.publisher.GrantID,
		publisherTestAudience, seed.private, now); !errors.Is(err, publisherproof.ErrProof) {
		t.Fatal("classical signing key was accepted", err)
	}
	assertion, err := publisherproof.Sign(seed.publisher.ID, seed.publisher.KeyID, seed.publisher.GrantID,
		publisherTestAudience, publisherproof.PrivateKey(seed.private.Seed()), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExchangePublisherAssertion(ctx, seed.publisher.ID, seed.publisher.GrantID,
		publisherTestAudience, assertion, "", now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("classical row accepted a reinterpreted seed", err)
	}
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	replacement := ReplacePublisherSigningKeyRequest{
		TeamID: seed.team, EditorID: seed.actor, PublisherIdentityID: seed.publisher.ID,
		ExpectedKeyID: seed.publisher.KeyID, KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix),
		PublicKey: public, Audience: "https://control.example/v1/publisher-identities/" + seed.publisher.ID + "/signing-key", Now: now,
	}
	replacement.Proof, err = publisherproof.Sign(seed.publisher.ID, replacement.KeyID, replacement.ExpectedKeyID,
		replacement.Audience, private, now)
	if err != nil {
		t.Fatal(err)
	}
	authorityBefore := publisherReplacementAuthoritySnapshot(t, database, seed.publisher.ID)
	if err := database.ReplacePublisherSigningKey(ctx, replacement); err != nil {
		t.Fatal("runtime could not replace the retained classical key", err)
	}
	if after := publisherReplacementAuthoritySnapshot(t, database, seed.publisher.ID); after != authorityBefore {
		t.Fatal("replacement changed pre-migration identities, grants, or services")
	}
	// the original row now records its explicit retirement. retain every field
	// in subsequent snapshots so unrelated runtime work cannot change it.
	before = commonOperationMigrationSnapshot(t, ctx, previous, seed)
	assertion, err = publisherproof.Sign(seed.publisher.ID, replacement.KeyID, seed.publisher.GrantID,
		publisherTestAudience, private, now)
	if err != nil {
		t.Fatal(err)
	}
	access, err := database.ExchangePublisherAssertion(ctx, seed.publisher.ID, seed.publisher.GrantID,
		publisherTestAudience, assertion, "", now)
	if err != nil {
		t.Fatal("saved pre-migration publisher credential is unusable", err)
	}
	until := now.Add(10 * time.Minute)
	request := AllocateServiceRequest{Invocation: mustOpaqueID(t, opaqueid.InvocationPrefix), ExpiresAt: &until,
		Configuration: ProjectServiceConfiguration{Target: "http://localhost:3000", Public: new(false)}}
	allocated, err := database.AllocatePublisherService(ctx, access.PublisherIdentity, request, now)
	if err != nil || allocated.ExpiresAt == nil || !allocated.ExpiresAt.Equal(until) {
		t.Fatal("runtime cannot allocate with the retained namespace credential", allocated.ID, err)
	}
	recovered, err := database.AllocatePublisherService(ctx, access.PublisherIdentity, request, now)
	if err != nil || recovered.ID != allocated.ID || recovered.ExpiresAt == nil || !recovered.ExpiresAt.Equal(until) {
		t.Fatal("runtime allocation retry changed identity or original expiry", recovered.ID, err)
	}
	service, err := database.CreateServiceAt(ctx, seed.team, seed.actor, "runtime-service", "runtime-service",
		ServicePlacement{}, now, ServiceMetadata{}, &ProjectServiceConfiguration{Target: "http://localhost:3001", Public: new(false)})
	if err != nil || service.Endpoint == nil {
		t.Fatal("runtime cannot create a saved service namespace", service.ID, err)
	}
	var ownsNamespace bool
	if err := database.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control.service_namespace_claims
	    WHERE namespace=$1 AND domain_id=$2 AND membership_id=$3 AND retired_at IS NULL)`,
		service.Endpoint.Hostname, seed.domain, seed.membership).Scan(&ownsNamespace); err != nil || !ownsNamespace {
		t.Fatal("runtime service did not capture its member namespace", ownsNamespace, err)
	}
	if after := commonOperationMigrationSnapshot(t, ctx, previous, seed); after != before {
		t.Fatal("new runtime work changed pre-migration data or credential authority")
	}
	var history string
	if err := previous.QueryRow(ctx, `SELECT jsonb_agg(v ORDER BY id)::text FROM control.goose_db_version v`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, directURL); err != nil {
		t.Fatal("repeated migration failed", err)
	}
	var repeated string
	if err := previous.QueryRow(ctx, `SELECT jsonb_agg(v ORDER BY id)::text FROM control.goose_db_version v`).Scan(&repeated); err != nil || repeated != history {
		t.Fatal("repeated migration changed schema history", err)
	}
	database.Close()
	reopened, err := Open(ctx, runtimeURL, testStorageKey, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal("runtime could not reopen the migrated database", err)
	}
	defer reopened.Close()
	if err := reopened.Readiness(ctx); err != nil {
		t.Fatal(err)
	}
	company.assertRuntimeAuthority(t, ctx, reopened)
	current, err := reopened.AuthenticatePublisherAccess(ctx, access.Token, "", now)
	if err != nil || current.ID != access.ID || current.GrantID != access.GrantID || current.KeyID != access.KeyID {
		t.Fatal("reopening changed the saved credential or issued access deadline", err)
	}
	var accessUntil time.Time
	if err := reopened.pool.QueryRow(ctx, `SELECT expires_at FROM control.publisher_access_tokens
	    WHERE publisher_identity_id=$1 AND grant_id=$2 AND key_id=$3`,
		access.ID, access.GrantID, access.KeyID).Scan(&accessUntil); err != nil || !accessUntil.Equal(access.Until) {
		t.Fatal("migration or reopen changed the original issued access deadline", err)
	}
	if got, err := reopened.GetServiceForPublisher(ctx, allocated.ID, current, now); err != nil || got.ID != allocated.ID {
		t.Fatal("reopened runtime lost its exact allocation", got.ID, err)
	}
	if got, err := reopened.GetService(ctx, service.ID, seed.actor); err != nil || got.ID != service.ID {
		t.Fatal("reopened runtime lost its saved service", got.ID, err)
	}
	assertCommonPreviousServiceRead(t, ctx, previous, seed.services[0])
	connection, err = previous.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	currentPID := connection.Conn().PgConn().PID()
	connection.Release()
	if currentPID != pid || previous.Stat().NewConnsCount() != connections {
		t.Fatal("old prepared traffic silently replaced its pre-migration backend")
	}
}

type commonOperationMigrationSeed struct {
	actor, team, membership, domain string
	services                        []string
	publisher                       PublisherIdentity
	private                         ed25519.PrivateKey
	now                             time.Time
}

func seedCommonOperationMigration(t *testing.T, ctx context.Context, owner *sql.DB, now time.Time) commonOperationMigrationSeed {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := commonOperationMigrationSeed{
		actor: mustOpaqueID(t, opaqueid.IdentityPrefix), team: mustOpaqueID(t, opaqueid.TeamPrefix),
		membership: mustOpaqueID(t, opaqueid.MembershipPrefix), domain: mustOpaqueID(t, opaqueid.DomainPrefix),
		services: []string{mustOpaqueID(t, opaqueid.ServicePrefix), mustOpaqueID(t, opaqueid.ServicePrefix)},
		private:  private, now: now,
	}
	seed.publisher = PublisherIdentity{
		ID: mustOpaqueID(t, opaqueid.PublisherIdentityPrefix), KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix),
		GrantID: mustOpaqueID(t, opaqueid.PublisherGrantPrefix),
	}
	slug := mustOpaqueID(t, opaqueid.SlugReservationPrefix)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO control.identities(id,kind,display_name,created_at,updated_at) VALUES($1,'authority','Before migration',$2,$2)`, []any{seed.actor, now}},
		{`INSERT INTO control.managed_label_reservations(label,created_at) VALUES('common-team',$1),('common-member',$1)`, []any{now}},
		{`INSERT INTO control.teams(id,kind,display_name,managed_label,created_by_identity_id,created_at,updated_at)
		    VALUES($1,'organization','common-team','common-team',$2,$3,$3)`, []any{seed.team, seed.actor, now}},
		{`INSERT INTO control.member_slug_reservations(id,team_id,member_slug,state,reserved_by_identity_id,created_at,activated_at)
		    VALUES($1,$2,'owner','active',$3,$4,$4)`, []any{slug, seed.team, seed.actor, now}},
		{`INSERT INTO control.team_memberships(id,team_id,identity_id,slug_reservation_id,managed_label,role,authority_revision,created_at,updated_at)
		    VALUES($1,$2,$3,$4,'common-member','owner',1,$5,$5)`, []any{seed.membership, seed.team, seed.actor, slug, now}},
		{`INSERT INTO control.domains(id,kind,canonical_domain,state,authority_revision,created_at,updated_at)
		    VALUES($1,'managed','example.test','ready',1,$2,$2)`, []any{seed.domain, now}},
		{`UPDATE control.teams SET default_domain_id=$2 WHERE id=$1`, []any{seed.team, seed.domain}},
		{`INSERT INTO control.services(id,team_id,name,protocol,domain_id,service_port,created_by_identity_id,idempotency_key,request_digest,created_at,updated_at)
		    VALUES($1,$3,'legacy-a','http',$4,443,$5,'legacy-a',sha256('legacy-a'::bytea),$6,$6),
		          ($2,$3,'legacy-b','http',$4,443,$5,'legacy-b',sha256('legacy-b'::bytea),$6,$6)`,
			[]any{seed.services[0], seed.services[1], seed.team, seed.domain, seed.actor, now}},
		{`INSERT INTO control.publisher_identities(id,team_id,name,kind,created_by_identity_id,ownership,created_at)
		    VALUES($1,$2,'before-migration','automation',$3,'team',$4)`, []any{seed.publisher.ID, seed.team, seed.actor, now}},
		{`INSERT INTO control.publisher_identity_keys(id,publisher_identity_id,public_key,revision,created_at)
		    VALUES($1,$2,$3,1,$4)`, []any{seed.publisher.KeyID, seed.publisher.ID, public, now}},
		{`INSERT INTO control.publisher_grants(id,publisher_identity_id,team_id,created_by_identity_id,kind,domain_id,namespace,membership_id,namespace_scope,created_at,expires_at)
		    VALUES($1,$2,$3,$4,'namespace',$5,'owner.common-team.example.test',$6,'member',$7,$8)`,
			[]any{seed.publisher.GrantID, seed.publisher.ID, seed.team, seed.actor, seed.domain, seed.membership, now, now.Add(time.Hour)}},
	} {
		if _, err := owner.ExecContext(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("populate previous schema", err)
		}
	}
	return seed
}

func assertCommonPreviousServiceRead(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service string) {
	t.Helper()
	var name string
	var digest []byte
	if err := pool.QueryRow(ctx, "common_previous_read", service).Scan(&name, &digest); err != nil || name != "legacy-a" || len(digest) != 32 {
		t.Fatal("old prepared service read changed shape or saved data", name, err)
	}
}

func commonOperationMigrationSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, seed commonOperationMigrationSeed) string {
	t.Helper()
	var result string
	if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(
	    (SELECT to_jsonb(record) FROM control.identities record WHERE id=$1),
	    (SELECT to_jsonb(record) FROM control.teams record WHERE id=$2),
	    (SELECT to_jsonb(record) FROM control.team_memberships record WHERE id=$3),
	    (SELECT to_jsonb(record) FROM control.domains record WHERE id=$4),
	    (SELECT jsonb_agg(to_jsonb(record)-'target_security' ORDER BY id) FROM control.services record WHERE id=ANY($5::text[])),
	    (SELECT to_jsonb(record) FROM control.publisher_identities record WHERE id=$6),
	    (SELECT to_jsonb(record)-'signing_algorithm' FROM control.publisher_identity_keys record WHERE id=$7),
	    (SELECT to_jsonb(record) FROM control.publisher_grants record WHERE id=$8),
	    (SELECT to_jsonb(record) FROM control.service_namespace_claims record WHERE namespace='legacy.common.example.test'),
	    (SELECT to_jsonb(record) FROM control.service_endpoints record WHERE hostname='legacy.common.example.test'))::text`,
		seed.actor, seed.team, seed.membership, seed.domain, seed.services,
		seed.publisher.ID, seed.publisher.KeyID, seed.publisher.GrantID).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func checkCommonMigrationClaimOverlap(t *testing.T, parent context.Context, database *Database, previous *pgxpool.Pool,
	seed commonOperationMigrationSeed, shape string, previousHolds, commit bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	label := fmt.Sprintf("%s-%t-%t", shape, previousHolds, commit)
	parentName := "parent." + label + ".common.example.test"
	childName := "child." + parentName
	gatePool, waiterPool := database.pool, previous
	heldName, wantedName := parentName, childName
	if previousHolds {
		gatePool, waiterPool = previous, database.pool
		heldName, wantedName = childName, parentName
	}
	write := func(ctx context.Context, tx pgx.Tx, old bool, hostname, source string) error {
		if !old {
			return claimServiceSourceHostname(ctx, tx, hostname, seed.domain,
				serviceSourceOwner{scope: NamespaceScopeShared, team: seed.team, key: source}, seed.now)
		}
		if shape == "claim" {
			_, err := tx.Exec(ctx, "common_previous_claim", hostname, source, seed.team, seed.domain, seed.now)
			return err
		}
		_, err := tx.Exec(ctx, "common_previous_endpoint", hostname, seed.services[1], source, seed.domain, seed.now)
		return err
	}
	gate, err := gatePool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if err := write(ctx, gate, previousHolds, heldName, "held-"+label); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	workers.Go(func() {
		attempt := func() (retErr error) {
			tx, err := waiterPool.Begin(ctx)
			if err != nil {
				return err
			}
			defer rollback(ctx, tx, "common migration conflicting claim", &retErr)()
			if err := write(ctx, tx, !previousHolds, wantedName, "waiter-"+label); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		done <- attempt()
	})
	waitForPostgresBlock(t, ctx, database, int32(gate.Conn().PgConn().PID()), done)
	progress, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	independent := func() (retErr error) {
		tx, err := database.pool.Begin(progress)
		if err != nil {
			return err
		}
		defer rollback(progress, tx, "common migration sibling claim", &retErr)()
		if err := claimServiceSourceHostname(progress, tx, "sibling."+label+".common.example.test", seed.domain,
			serviceSourceOwner{scope: NamespaceScopeShared, team: seed.team, key: "sibling-" + label}, seed.now); err != nil {
			return err
		}
		return tx.Commit(progress)
	}
	if err := independent(); err != nil {
		t.Fatal("overlapping owners delayed a disjoint sibling name", err)
	}
	if commit {
		err = gate.Commit(ctx)
	} else {
		err = gate.Rollback(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	err = awaitIntegrationResult(t, ctx, done)
	var pgErr *pgconn.PgError
	conflict := errors.Is(err, ErrServiceConflict) || errors.As(err, &pgErr) && pgErr.Code == "23505"
	if commit && !conflict || !commit && err != nil {
		t.Fatal("old/new runtime writers missed the committed overlap or rollback", err)
	}
	var retained int
	if err := database.pool.QueryRow(ctx, `SELECT
	    (SELECT count(*) FROM control.service_namespace_claims WHERE namespace=ANY($1::text[]))+
	    (SELECT count(*) FROM control.service_endpoints WHERE hostname=ANY($1::text[]))`,
		[]string{heldName, wantedName}).Scan(&retained); err != nil || retained != 1 {
		t.Fatal("conflicting ownership survived or rollback lost the successful replacement", retained, err)
	}
}
