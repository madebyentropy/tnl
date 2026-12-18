package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/pressly/goose/v3"
)

func TestIntegrationPublisherHistoryMigrationConcurrentBuildGuard(t *testing.T) {
	owner, directURL, _, previous := publisherHistoryMigrationFixture(t, 9)
	checkPreviousPublisherHistoryLookups(t, previous)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	workers.Go(func() { done <- Migrate(ctx, directURL) })
	for {
		var waiting, holding string
		err := owner.QueryRowContext(ctx, `SELECT waiting.query,holding.query
			FROM pg_stat_activity waiting
			CROSS JOIN LATERAL unnest(pg_blocking_pids(waiting.pid)) blocker(pid)
			JOIN pg_stat_activity holding ON holding.pid=blocker.pid
			WHERE waiting.datname=current_database() AND holding.state='idle in transaction'
			AND EXISTS(SELECT 1 FROM pg_locks locked WHERE locked.pid=holding.pid
				AND locked.relation='control.schema_migration_lock'::regclass AND locked.granted)`).
			Scan(&waiting, &holding)
		if err == nil {
			t.Fatalf("concurrent build waits on its own transaction-held migration guard: waiting=%s holding=%s", waiting, holding)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("uncontended concurrent migration failed", err)
			}
			return
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}

func TestIntegrationPublisherHistoryLookupPlans(t *testing.T) {
	f := newPublisherHistoryFixture(t, 2048)
	capture := &loadQueryPlan{DBTX: f.database.pool}
	q := controlstatedb.New(capture)
	if count, err := historicalMemberCount(t.Context(), capture, f.target.id); err != nil || count != 2 {
		t.Fatal("indexed count lost the revoked member", count, err)
	}
	assertPublisherHistoryLookupPlan(t, f.database.pool, capture, "deployment_publisher_members",
		"deployment_publisher_members_enrollment_lookup", 2)
	if known, err := q.PublisherPublicKeyExists(t.Context(), f.knownKey); err != nil || !known {
		t.Fatal("indexed lookup omitted the retired key", known, err)
	}
	assertPublisherHistoryLookupPlan(t, f.database.pool, capture, "publisher_identity_keys",
		"publisher_identity_keys_public_key_lookup", 1)
	if known, err := q.PublisherPublicKeyExists(t.Context(), f.freshKey); err != nil || known {
		t.Fatal("indexed lookup accepted a fresh key as reused", known, err)
	}
	assertPublisherHistoryLookupPlan(t, f.database.pool, capture, "publisher_identity_keys",
		"publisher_identity_keys_public_key_lookup", 0)
}

func assertPublisherHistoryLookupPlan(t *testing.T, pool *pgxpool.Pool, capture *loadQueryPlan, table, index string, limit float64) {
	t.Helper()
	var raw []byte
	if err := pool.QueryRow(t.Context(), "EXPLAIN (ANALYZE, FORMAT JSON) "+capture.sql, capture.args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan publisherHistoryPlan `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("invalid indexed lookup plan", err)
	}
	rows, indexes := plans[0].Plan.visited(table)
	if rows > limit || !slices.Contains(indexes, index) {
		t.Fatalf("lookup scanned unrelated history: rows=%.0f indexes=%v plan=%s", rows, indexes, raw)
	}
}

func TestIntegrationPublisherHistoryMigrationPreservesPopulatedLookups(t *testing.T) {
	for _, version := range []int64{1, 8, 9} {
		t.Run(fmt.Sprintf("from-v%d", version), func(t *testing.T) {
			_, directURL, runtimeURL, previous := publisherHistoryMigrationFixture(t, version)
			ctx := t.Context()
			before := publisherHistoryMigrationSnapshot(t, previous)
			checkPreviousPublisherHistoryLookups(t, previous)
			connections := previous.Stat().NewConnsCount()
			if err := Migrate(ctx, directURL); err != nil {
				t.Fatal(err)
			}
			checkPreviousPublisherHistoryLookups(t, previous)
			if got := publisherHistoryMigrationSnapshot(t, previous); got != before {
				t.Fatal("lookup indexes changed saved members, keys, or credentials")
			}
			if previous.Stat().NewConnsCount() != connections {
				t.Fatal("old prepared lookups did not survive on their existing connection")
			}
			assertPublisherHistoryIndexes(t, previous)
			exercisePublisherHistoryRuntimeRole(t, runtimeURL)
		})
	}
}

func TestIntegrationPublisherHistoryMigrationRecoversPartialBuild(t *testing.T) {
	for _, table := range []string{"publisher_identity_keys", "deployment_publisher_members"} {
		t.Run(table, func(t *testing.T) {
			_, directURL, _, previous := publisherHistoryMigrationFixture(t, 9)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			checkPreviousPublisherHistoryLookups(t, previous)
			held, err := previous.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, held)
			// an old writer does not conflict with the concurrent build's table
			// lock, but its transaction must finish before that build can publish.
			if _, err := held.Exec(ctx, `LOCK TABLE `+pgx.Identifier{"control", table}.Sanitize()+` IN ROW EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			err = Migrate(ctx, directURL)
			var blocked *pgconn.PgError
			if !errors.As(err, &blocked) || blocked.Code != "55P03" {
				t.Fatal("concurrent index build lost its bounded lock wait", err)
			}
			if version, err := readSchemaVersion(ctx, previous); err != nil || version != 9 {
				t.Fatal("partial index build advanced the schema version", version, err)
			}
			index := "publisher_identity_keys_public_key_lookup"
			if table == "deployment_publisher_members" {
				index = "deployment_publisher_members_enrollment_lookup"
				var valid bool
				if err := previous.QueryRow(ctx, `SELECT indisvalid FROM pg_index
					WHERE indexrelid='control.publisher_identity_keys_public_key_lookup'::regclass`).Scan(&valid); err != nil || !valid {
					t.Fatal("fixture did not retain the first completed index", valid, err)
				}
			}
			var invalid bool
			if err := previous.QueryRow(ctx, `SELECT NOT indisvalid FROM pg_index
				WHERE indexrelid=to_regclass($1)`, "control."+index).Scan(&invalid); err != nil || !invalid {
				t.Fatal("failed concurrent build did not leave its expected invalid index", invalid, err)
			}
			checkPreviousPublisherHistoryLookups(t, previous)
			// a failed build must not disable ordinary old writes or tighten the
			// released rule that the same public key can appear on saved keys.
			if _, err := previous.Exec(ctx, `INSERT INTO control.publisher_identity_keys
				(id,publisher_identity_id,public_key,revision,created_at,retired_at)
				VALUES('old-retry-key','old-other-publisher',sha256('old-public-key'::bytea),2,now(),now())`); err != nil {
				t.Fatal("partial build blocked or changed an old insert", err)
			}
			before := publisherHistoryMigrationSnapshot(t, previous)
			if err := held.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, directURL); err != nil {
				t.Fatal("migration did not recover its invalid or partial indexes", err)
			}
			assertPublisherHistoryIndexes(t, previous)
			checkPreviousPublisherHistoryLookups(t, previous)
			if after := publisherHistoryMigrationSnapshot(t, previous); after != before {
				t.Fatal("retry changed data while rebuilding its own partial indexes")
			}
		})
	}
}

func TestIntegrationPublisherHistoryMigrationCancellationDuringBuild(t *testing.T) {
	owner, directURL, _, previous := publisherHistoryMigrationFixture(t, 9)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	held, err := previous.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, held)
	if _, err := held.Exec(ctx, `LOCK TABLE control.publisher_identity_keys IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	calling, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	workers.Go(func() { done <- Migrate(calling, directURL) })
	waitForMigrationQuery(t, ctx, owner, "CREATE INDEX CONCURRENTLY publisher_identity_keys_public_key_lookup%", done)
	stop()
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, context.Canceled) {
		t.Fatal("index build lost its caller's cancellation", err)
	}
	if version, err := readSchemaVersion(ctx, previous); err != nil || version != 9 {
		t.Fatal("canceled build advanced the applied schema", version, err)
	}
	checkPreviousPublisherHistoryLookups(t, previous)
	if err := held.Commit(ctx); err != nil {
		t.Fatal("canceled build broke the existing writer", err)
	}
	if err := Migrate(ctx, directURL); err != nil {
		t.Fatal("canceled build leaked its session guard or partial index", err)
	}
	assertPublisherHistoryIndexes(t, previous)
}

func publisherHistoryMigrationFixture(t *testing.T, version int64) (*sql.DB, string, string, *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	directURL := newDisposableControlStateDatabaseURL(t, "publisher_history_migration")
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
	if _, err := provider.UpTo(ctx, version); err != nil {
		t.Fatal(err)
	}
	// these old-schema rows exercise both full lookup indexes, including
	// duplicate public keys, a retired signing key, and a revoked member.
	if _, err := owner.ExecContext(ctx, `
		INSERT INTO control.identities(id,kind,display_name,created_at,updated_at)
			VALUES('old-actor','authority','Old actor',now(),now());
		INSERT INTO control.managed_label_reservations(label,created_at) VALUES('old-team',now());
		INSERT INTO control.teams(id,kind,display_name,managed_label,created_by_identity_id,created_at,updated_at)
			VALUES('old-team','organization','old-team','old-team','old-actor',now(),now());
		INSERT INTO control.applied_projects
			(team_id,project_key,source_fingerprint,configuration_ciphertext,storage_key_id,created_by_identity_id,updated_at)
			VALUES('old-team','old-project',repeat('a',64),'old-project-bytes'::bytea,'old-storage-key','old-actor',now());
		INSERT INTO control.deployments(id,team_id,project_key,name)
			VALUES('old-deployment','old-team','old-project','production');
		INSERT INTO control.deployment_publisher_enrollments
			(id,deployment_id,secret_digest,max_members,created_by_identity_id,expires_at,
			 create_principal_id,idempotency_key,request_digest,secret_ciphertext,storage_key_id)
			VALUES('old-enrollment','old-deployment',sha256('old-secret'::bytea),1,'old-actor',now()+interval '1 hour',
				'old-actor','old-request',sha256('old-request'::bytea),'old-secret-bytes'::bytea,'old-storage-key');
		INSERT INTO control.publisher_identities
			(id,team_id,name,kind,created_by_identity_id,ownership,created_at,revoked_at)
			VALUES('old-publisher','old-team','old-publisher','installed','old-actor','team',now(),now()),
				('old-other-publisher','old-team','old-other','installed','old-actor','team',now(),now());
		INSERT INTO control.publisher_identity_keys
			(id,publisher_identity_id,public_key,revision,created_at,retired_at)
			VALUES('old-key','old-publisher',sha256('old-public-key'::bytea),1,now(),now()),
				('old-other-key','old-other-publisher',sha256('old-public-key'::bytea),1,now(),now());
		INSERT INTO control.deployment_publisher_members
			(publisher_identity_id,deployment_id,enrollment_id,public_key,key_id)
			VALUES('old-publisher','old-deployment','old-enrollment',sha256('old-public-key'::bytea),'old-key');`); err != nil {
		t.Fatal(err)
	}
	runtimeURL := rollingMigrationRuntimeURL(t, owner, directURL, config.Database+"_runtime")
	poolConfig, err := pgxpool.ParseConfig(runtimeURL)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.MinConns, poolConfig.MaxConns = 0, 2
	previous, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(previous.Close)
	return owner, directURL, runtimeURL, previous
}

func publisherHistoryMigrationSnapshot(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var snapshot string
	if err := pool.QueryRow(t.Context(), `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(record) ORDER BY record.id) FROM control.publisher_identities record),
		(SELECT jsonb_agg(to_jsonb(record)-'signing_algorithm' ORDER BY record.id) FROM control.publisher_identity_keys record),
		(SELECT jsonb_agg(to_jsonb(record)-'signing_algorithm' ORDER BY record.publisher_identity_id) FROM control.deployment_publisher_members record),
		(SELECT jsonb_agg(to_jsonb(record) ORDER BY record.id) FROM control.deployment_publisher_enrollments record))::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func checkPreviousPublisherHistoryLookups(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	var count int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM control.deployment_publisher_members
		WHERE enrollment_id=$1`, "old-enrollment").Scan(&count); err != nil || count != 1 {
		t.Fatal("previous enrollment count changed", count, err)
	}
	var exists bool
	if err := pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM control.publisher_identity_keys
		WHERE public_key=sha256($1::bytea))`, []byte("old-public-key")).Scan(&exists); err != nil || !exists {
		t.Fatal("previous public-key lookup lost retired keys", exists, err)
	}
}

func assertPublisherHistoryIndexes(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	var indexes int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_index WHERE indisvalid AND indisready AND NOT indisunique
		AND indexrelid IN('control.publisher_identity_keys_public_key_lookup'::regclass,
			'control.deployment_publisher_members_enrollment_lookup'::regclass)`).Scan(&indexes); err != nil || indexes != 2 {
		t.Fatal("lookup indexes are missing, invalid, or tightened uniqueness", indexes, err)
	}
}

func exercisePublisherHistoryRuntimeRole(t *testing.T, runtimeURL string) {
	t.Helper()
	ctx := t.Context()
	d, err := Open(ctx, runtimeURL, testStorageKey, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Readiness(ctx); err != nil {
		t.Fatal(err)
	}
	var canCreate bool
	if err := d.pool.QueryRow(ctx, `SELECT has_schema_privilege(current_user,'control','CREATE')`).Scan(&canCreate); err != nil || canCreate {
		t.Fatal("runtime role unexpectedly owns migration authority", canCreate, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	r, scope := stagedEnvironments(t, d, now)
	enrollment := seedHistoricalEnrollment(t, d, scope, 1, now)
	_, key := enrollment.member(t, d, now)
	public := key.Public().(publisherproof.PublicKey)
	if count, err := historicalMemberCount(ctx, d.pool, enrollment.id); err != nil || count != 1 {
		t.Fatal("runtime cannot use the indexed enrollment count", count, err)
	}
	if known, err := controlstatedb.New(d.pool).PublisherPublicKeyExists(ctx, public); err != nil || !known {
		t.Fatal("runtime cannot use the indexed key lookup", known, err)
	}
	host := pairPublicationHost(t, d, &r)
	if _, err := d.PushEnvironment(ctx, r); err != nil {
		t.Fatal(err)
	}
	proof, _ := testPublisherProof(t, host.installation, host.integration.ID, "new-process", now)
	old := proof
	old.PublicKey = public
	if _, err := d.RegisterIntegrationPublisher(ctx, old, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("historical key registered as a fresh process", err)
	}
	member, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(member.Assignments) != 1 {
		t.Fatal("migrated runtime cannot register a fresh publisher", err)
	}
	replayed, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || replayed.ID != member.ID || replayed.KeyID != member.KeyID || !slices.Equal(replayed.Assignments, member.Assignments) {
		t.Fatal("index migration changed registration recovery", err)
	}
}
