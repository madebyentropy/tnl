package state

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/region"
	"github.com/pressly/goose/v3"
)

func TestIntegrationServiceEndpointDNSRetryMigration(t *testing.T) {
	for _, prior := range []int64{1, 2, 3, 4, 5, 6, 7} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			checkPopulatedDNSSchemaUpgrade(t, prior)
		})
	}
}

func TestIntegrationServiceRunWithdrawalMigration(t *testing.T) {
	checkPopulatedDNSSchemaUpgrade(t, 22)
}

func TestIntegrationAssignmentMigration(t *testing.T) {
	checkPopulatedDNSSchemaUpgrade(t, 23)
}

func TestIntegrationAppPublisherMigration(t *testing.T) {
	checkPopulatedDNSSchemaUpgrade(t, 24)
}

func TestIntegrationActivationModeMigration(t *testing.T) {
	checkPopulatedDNSSchemaUpgrade(t, 25)
}

func checkPopulatedDNSSchemaUpgrade(t *testing.T, priorVersion int64) {
	t.Helper()
	ctx := t.Context()
	url := newDisposableControlStateDatabaseURL(t, "dns_retry_migration")
	cfg, err := parseDirectConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := ensureMigrationLock(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	migrations, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations,
		goose.WithTableName(versionTable), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, priorVersion); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	const serviceID = "svc_0123456789ABCDEFGHIJKL"
	const retiredHost = "retired.example.test"
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := pool.Exec(ctx, `
	    INSERT INTO control.identities(id,kind,display_name,created_at,updated_at)
	        VALUES ('actor','authority','Actor',now(),now());
	    INSERT INTO control.managed_label_reservations(label,created_at) VALUES ('team',now());
	    INSERT INTO control.teams(id,kind,display_name,managed_label,created_by_identity_id,created_at,updated_at)
	        VALUES ('team','organization','team','team','actor',now(),now());
	    INSERT INTO control.domains(id,kind,canonical_domain,state,authority_revision,created_at,updated_at)
	        VALUES ('dom_0123456789ABCDEFGHIJKL','managed','example.test','ready',1,now(),now());
	    INSERT INTO control.services(id,team_id,name,protocol,domain_id,certificate_hostname,created_by_identity_id,
	                                 idempotency_key,request_digest,created_at,updated_at)
	        VALUES ('svc_0123456789ABCDEFGHIJKL','team','app','http','dom_0123456789ABCDEFGHIJKL','app.example.test','actor',
	                'create-app',sha256('create-app'::bytea),now(),now());`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO control.service_endpoints
	    (hostname,service_id,domain_id,namespace,ingress_pool_id,public,dns_automation,dns_state,
	     dns_revision,dns_attempts,dns_available_at,dns_last_error,dns_work_owner,dns_work_epoch,dns_work_expires_at,
	     created_at,retired_at,reusable_after)
	    VALUES ('app.example.test',$1,'dom_0123456789ABCDEFGHIJKL','app.example.test','ingress-a',true,true,'published',
	            12,90,NULL,NULL,NULL,90,NULL,$2,NULL,NULL),
	           ($3,$1,'dom_0123456789ABCDEFGHIJKL',$3,'ingress-a',false,true,'removing',
	            23,99,$2,'server.dns_failed','old-worker',99,$4,$2,$2,$5)`,
		serviceID, now, retiredHost, now.Add(time.Minute), now.Add(7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	const aliasHost = "p-aaaaaaaaaaaaaaaaaaaaaaaaaa.live.example.test"
	if _, err := pool.Exec(ctx, `
	    INSERT INTO control.publisher_identities(id,team_id,name,kind,created_by_identity_id,ownership,created_at)
	        VALUES ('publisher','team','browser','run','actor','team',now());
	    INSERT INTO control.publisher_identity_keys(id,publisher_identity_id,public_key,revision,created_at)
	        VALUES ('signing-key','publisher',sha256('key'::bytea),1,now());
	    INSERT INTO control.publisher_grants(id,publisher_identity_id,team_id,created_by_identity_id,kind,service_id,protocols,created_at)
	        VALUES ('grant','publisher','team','actor','service','svc_0123456789ABCDEFGHIJKL',ARRAY['http'],now());
	    INSERT INTO control.service_runs
	        (id,service_id,team_id,protocol,run_number,publisher_identity_id,publisher_grant_id,publisher_key_id,
	         idempotency_key,request_digest,preparation_expires_at,assignment_seed_ciphertext,assignment_seed_storage_key_id,
	         state,traffic_limits,certificate_cache_key,certificate_scope,certificate_identifiers,certificate_domain_id,
	         certificate_hostname,certificate_namespace,run_hostname,run_alias_parent,created_at,publisher_expires_at,
	         serving_observed_at,serving_until)
	        VALUES ('srun_0123456789ABCDEFGHIJKL','svc_0123456789ABCDEFGHIJKL','team','http',1,'publisher','grant','signing-key',
	                'legacy',sha256('legacy'::bytea),now()+interval '1 minute','legacy-seed'::bytea,'legacy-key',
	                'prepared','{}','legacy-cache-key','app.example.test',ARRAY['app.example.test','p-aaaaaaaaaaaaaaaaaaaaaaaaaa.live.example.test'],
	                'dom_0123456789ABCDEFGHIJKL','app.example.test','app.example.test','p-aaaaaaaaaaaaaaaaaaaaaaaaaa.live.example.test',
	                'live.example.test',now(),now()+interval '1 minute',now(),now()+interval '1 minute');
	    INSERT INTO control.service_endpoints
	        (hostname,service_id,service_run_id,publisher_identity_id,publisher_alias_parent,domain_id,namespace,
	         ingress_pool_id,public,dns_automation,dns_state,created_at)
	        VALUES ('p-aaaaaaaaaaaaaaaaaaaaaaaaaa.live.example.test','svc_0123456789ABCDEFGHIJKL',
	                'srun_0123456789ABCDEFGHIJKL','publisher','live.example.test','dom_0123456789ABCDEFGHIJKL',
	                'p-aaaaaaaaaaaaaaaaaaaaaaaaaa.live.example.test','ingress-a',true,true,'published',now());`); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var value string
		if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(
		    (SELECT to_jsonb(s)-'target_security' FROM control.services s WHERE id=$1),
		    (SELECT jsonb_agg(to_jsonb(e)-'dns_consecutive_errors'-'wildcard_dns' ORDER BY hostname)
		     FROM control.service_endpoints e WHERE service_id=$1),
		    (SELECT jsonb_agg(to_jsonb(e) ORDER BY cursor) FROM control.service_audit_events e WHERE service_id=$1),
		    (SELECT jsonb_agg(to_jsonb(r) ORDER BY run_number) FROM control.service_runs r WHERE service_id=$1))::text`, serviceID).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	runtimeURL := rollingMigrationRuntimeURL(t, sqlDB, url, cfg.Database+"_read_runtime")
	// some installations grant writes to future tables by default. the runtime
	// needs the same read-only change records in both configurations.
	if priorVersion == 2 {
		if _, err := sqlDB.ExecContext(ctx, `ALTER DEFAULT PRIVILEGES IN SCHEMA control GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO `+pgx.Identifier{cfg.Database + "_read_runtime"}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	if priorVersion >= 4 {
		// the v4 runtime inherited select alone on the change records.
		if _, err := sqlDB.ExecContext(ctx, fmt.Sprintf(`REVOKE INSERT,UPDATE,DELETE ON control.read_dependency_versions FROM %s`, pgx.Identifier{cfg.Database + "_read_runtime"}.Sanitize())); err != nil {
			t.Fatal(err)
		}
	}
	if priorVersion >= 6 {
		if _, err := sqlDB.ExecContext(ctx, `REVOKE ALL ON control.pending_change_publications FROM `+pgx.Identifier{cfg.Database + "_read_runtime"}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	if priorVersion >= 23 {
		// the v23 serving role can insert a withdrawal but never change it.
		if _, err := sqlDB.ExecContext(ctx, `REVOKE UPDATE,DELETE ON control.service_run_withdrawals FROM `+pgx.Identifier{cfg.Database + "_read_runtime"}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	if priorVersion >= 24 {
		role := pgx.Identifier{cfg.Database + "_read_runtime"}.Sanitize()
		// reproduce the v24 column grants on already-existing tables.
		if _, err := sqlDB.ExecContext(ctx, `REVOKE UPDATE,DELETE ON control.integration_publishers,control.integration_installations,
			control.integration_assignments,control.integration_publisher_scopes,control.publisher_activations FROM `+role+`;
			GRANT UPDATE(revoked_at) ON control.integration_assignments TO `+role+`;
			GRANT UPDATE(id,requested_at,launch_before) ON control.publisher_activations TO `+role+`;
			GRANT UPDATE(verified_at,lease_expires_at) ON control.integration_publishers TO `+role); err != nil {
			t.Fatal(err)
		}
	}
	runtimeConfig, err := pgxpool.ParseConfig(runtimeURL)
	if err != nil {
		t.Fatal(err)
	}
	runtimeConfig.MaxConns = 1
	runtime, err := pgxpool.NewWithConfig(ctx, runtimeConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	oldRead := func(pool *pgxpool.Pool) {
		t.Helper()
		if priorVersion >= 24 {
			// keep using the previous writer before and after the migration.
			if _, err := pool.Exec(ctx, `INSERT INTO control.integration_installations
				(id,team_id,requested_name,provider,compute,account_id,region,resource_id,runtime_identity,
				 runtime_role_id,compute_resource,launcher_arn,verified_at,approve_before)
				VALUES ($1,'team','old','aws','ecs','123456789012','us-west-2',$1,'role','role-id','service','launcher',now(),now()+interval '1 hour')`,
				mustOpaqueID(t, "setup_")); err != nil {
				t.Fatal("old installation writer", err)
			}
			// the v24 generated query lists the original columns explicitly.
			rows, err := pool.Query(ctx, `SELECT team_id,project_key,service,deployment_id,service_id,visitor_grant_id,desired_revision
				FROM control.applied_project_services WHERE deployment_id=$1 ORDER BY service`, "previous")
			if err != nil {
				t.Fatal("old prepared binding read", err)
			}
			rows.Close()
			if _, err := pool.Exec(ctx, `UPDATE control.applied_project_services SET desired_revision=$2 WHERE deployment_id=$1`, "previous", 1); err != nil {
				t.Fatal("old prepared binding write", err)
			}
		}
		var name string
		if err := pool.QueryRow(ctx, `SELECT name FROM control.services WHERE id=$1`, serviceID).Scan(&name); err != nil || name != "app" {
			t.Fatal("old service read", name, err)
		}
		rows, err := pool.Query(ctx, `SELECT * FROM control.service_runs WHERE service_id=$1`, serviceID)
		if err != nil {
			t.Fatal("old prepared run read", err)
		}
		if !rows.Next() {
			t.Fatal("saved run disappeared", rows.Err())
		}
		rows.Close()
		if priorVersion >= 3 {
			var published bool
			if err := pool.QueryRow(ctx, `SELECT control.publisher_alias_dns_until(endpoint,$2)='infinity'::timestamptz
				FROM control.service_endpoints endpoint WHERE hostname=$1`, aliasHost, now).Scan(&published); err != nil || !published {
				t.Fatal("old prepared endpoint DNS read", published, err)
			}
		}
	}
	oldRead(runtime)
	const savedAuditID = "before-migration-audit-0123456789abcdef"
	if _, err := runtime.Exec(ctx, `SELECT control.append_service_audit($1,'team',$2,'apply',now())`, savedAuditID, serviceID); err != nil {
		t.Fatal("previous runtime cannot save audit history before migration", err)
	}
	readAuditCursor := func() int64 {
		t.Helper()
		var cursor int64
		if err := runtime.QueryRow(ctx, `SELECT cursor FROM control.service_audit_events WHERE id=$1`, savedAuditID).Scan(&cursor); err != nil {
			t.Fatal(err)
		}
		return cursor
	}
	savedCursor := readAuditCursor()
	readAuditSequence := func() string {
		t.Helper()
		var identity string
		if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(c.oid,c.relowner,c.relacl,a.attidentity,
			s.seqstart,s.seqincrement,s.seqmin,s.seqmax,s.seqcache,s.seqcycle)::text
			FROM pg_class c JOIN pg_sequence s ON s.seqrelid=c.oid
			JOIN pg_attribute a ON a.attrelid='control.service_audit_events'::regclass AND a.attname='cursor'
			WHERE c.oid=pg_get_serial_sequence('control.service_audit_events','cursor')::regclass`).Scan(&identity); err != nil {
			t.Fatal(err)
		}
		return identity
	}
	auditSequence := readAuditSequence()
	before := snapshot()
	oldConnections := runtime.Stat().NewConnsCount()
	var functionIdentity string
	var publicationFunctions string
	if priorVersion >= 4 {
		if err := pool.QueryRow(ctx, `SELECT oid::text||'/'||proowner::text||'/'||COALESCE(proacl::text,'') FROM pg_proc
			WHERE oid='control.publisher_alias_dns_until(control.service_endpoints,timestamptz)'::regprocedure`).Scan(&functionIdentity); err != nil {
			t.Fatal(err)
		}
	}
	if priorVersion >= 6 {
		if err := pool.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_array(oid,proowner,proacl) ORDER BY proname)::text
			FROM pg_proc WHERE oid=ANY(ARRAY[
				'control.publish_pending_changes()'::regprocedure,
				'control.queue_service_audit_cursor()'::regprocedure])`).Scan(&publicationFunctions); err != nil {
			t.Fatal(err)
		}
	}
	if version, err := readSchemaVersion(ctx, pool); err != nil || version != priorVersion {
		t.Fatal("fixture is not on the previous schema", version, err)
	}
	versionError := fmt.Sprintf("incompatible database schema version %d", priorVersion)
	if err := (&Database{pool: pool}).Readiness(ctx); err == nil || !strings.Contains(err.Error(), versionError) {
		t.Fatal("readiness accepted the unmigrated database", err)
	}
	prior, err := Open(ctx, url, testStorageKey, "", naming.ManagedURLModeGenerated)
	if prior != nil {
		prior.Close()
	}
	if err == nil || !strings.Contains(err.Error(), versionError) {
		t.Fatal("serving accepted the unmigrated database", err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE control.operator_nameserver_hostnames RENAME TO unsupported_nameserver_layout`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, url); err == nil || !strings.Contains(err.Error(), "incompatible version 1 database schema") {
		t.Fatal("migration accepted an older database marked v1", err)
	}
	if version, err := readSchemaVersion(ctx, pool); err != nil || version != priorVersion || snapshot() != before {
		t.Fatal("rejection changed migration history or saved state", version, err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE control.unsupported_nameserver_layout RENAME TO operator_nameserver_hostnames`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Migrate(ctx, url); err != nil {
			t.Fatal(err)
		}
		if snapshot() != before {
			t.Fatal("migration changed the service, endpoint, or saved DNS work")
		}
	}
	d, err := Open(ctx, url, testStorageKey, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	oldRead(runtime)
	if readAuditCursor() != savedCursor {
		t.Fatal("migration changed the saved audit bookmark")
	}
	if readAuditSequence() != auditSequence {
		t.Fatal("migration changed the audit identity sequence, owner, or grants")
	}
	var preferences []string
	for _, r := range region.All()[:12] {
		preferences = append(preferences, string(r.ID))
	}
	if _, err := runtime.Exec(ctx, `UPDATE control.service_runs SET preferred_regions=$1 WHERE id='srun_0123456789ABCDEFGHIJKL'`, preferences); err != nil {
		t.Fatal("runtime cannot save expanded region ordering", err)
	}
	// an old writer can still save the released short form, on the same pool.
	if _, err := runtime.Exec(ctx, `UPDATE control.service_runs SET preferred_regions=$1 WHERE id='srun_0123456789ABCDEFGHIJKL'`, []string{"local"}); err != nil {
		t.Fatal("old regional writer stopped serving", err)
	}
	if runtime.Stat().NewConnsCount() != oldConnections {
		t.Fatal("previous endpoint read did not survive on its open connection")
	}
	if priorVersion >= 4 {
		var after string
		if err := pool.QueryRow(ctx, `SELECT oid::text||'/'||proowner::text||'/'||COALESCE(proacl::text,'') FROM pg_proc
			WHERE oid='control.publisher_alias_dns_until(control.service_endpoints,timestamptz)'::regprocedure`).Scan(&after); err != nil || after != functionIdentity {
			t.Fatal("migration changed the existing function identity, owner, or grants", err)
		}
	}
	if priorVersion >= 6 {
		var after string
		if err := pool.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_array(oid,proowner,proacl) ORDER BY proname)::text
			FROM pg_proc WHERE oid=ANY(ARRAY[
				'control.publish_pending_changes()'::regprocedure,
				'control.queue_service_audit_cursor()'::regprocedure])`).Scan(&after); err != nil || after != publicationFunctions {
			t.Fatal("migration changed the publication function identities, owners, or grants", err)
		}
	}
	if _, err := runtime.Exec(ctx, `SELECT control.touch_visitor_policy_watch($1)`, serviceID); err != nil {
		t.Fatal("old write after migration", err)
	}
	var recorded bool
	if err := runtime.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control.read_dependency_versions WHERE topic='watch' AND bucket=(hashtext($1)&255))`, serviceID).Scan(&recorded); err != nil || !recorded {
		t.Fatal("runtime could not read committed invalidation", err)
	}
	if _, err := runtime.Exec(ctx, `DELETE FROM control.read_dependency_versions WHERE false`); err == nil {
		t.Fatal("reader can erase change records")
	}
	if _, err := runtime.Exec(ctx, `SELECT * FROM control.pending_change_publications`); err == nil {
		t.Fatal("runtime can access the migration-owned publication queue")
	}
	var schedulingPermission bool
	if err := runtime.QueryRow(ctx, `SELECT has_function_privilege(current_user,
		'control.schedule_change_publication()','EXECUTE')`).Scan(&schedulingPermission); err != nil || schedulingPermission {
		t.Fatal("runtime can execute the private publication scheduler", schedulingPermission, err)
	}
	if _, err := runtime.Exec(ctx, `SELECT control.append_service_audit('migration-audit-0123456789abcdef','team',$1,'apply',now())`, serviceID); err != nil {
		t.Fatal("previous runtime cannot publish an audit event", err)
	}
	var auditCursor int64
	if err := runtime.QueryRow(ctx, `SELECT cursor FROM control.service_audit_events WHERE id='migration-audit-0123456789abcdef'`).Scan(&auditCursor); err != nil || auditCursor <= savedCursor {
		t.Fatal("previous runtime cannot read its finalized audit event", auditCursor, err)
	}
	if _, err := runtime.Exec(ctx, `UPDATE control.publisher_identity_keys SET retired_at=$1 WHERE id='signing-key'`, now); err != nil {
		t.Fatal("previous runtime cannot publish a registered-key change", err)
	}
	if _, err := runtime.Exec(ctx, `UPDATE control.publisher_identity_keys SET retired_at=NULL WHERE id='signing-key'`); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, runtimeURL, testStorageKey, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.Readiness(ctx); err != nil {
		t.Fatal(err)
	}
	if priorVersion == 24 || priorVersion == 22 {
		var restricted bool
		if err := runtime.QueryRow(ctx, `SELECT NOT has_column_privilege('control.integration_publishers','app_assignment_id','UPDATE')`).Scan(&restricted); err != nil || !restricted {
			t.Fatal("runtime can retarget an app publisher", err)
		}
		checkAppPublisherScope(t, reopened, now)
	}
	if priorVersion == 25 {
		var compatible bool
		if err := runtime.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(launcher_enabled AND launcher_observed_at IS NULL)
			FROM control.integration_installations WHERE requested_name='old'`).Scan(&compatible); err != nil || !compatible {
			t.Fatal("previous installations lost startup from zero", err)
		}
	}
	if priorVersion == 25 || priorVersion == 23 || priorVersion == 2 {
		request, saved, subject := testOnDemandEnvironment(t, reopened, now, "example.test")
		registerCertificatePlanRelays(t, reopened, now)
		checkActivationModeChange(t, reopened, request, saved, subject, nil)
		_, err := reopened.SelectVisitorServiceRun(ctx, saved.Services[0].ServiceID, subject, now)
		var demand *PublisherDemand
		if !errors.As(err, &demand) || demand.LauncherARN == "" {
			t.Fatal("pooled runtime failed to activate", err)
		}
		access := checkTaskPublisher(t, reopened, request, demand, now)
		if env, err := reopened.AssignedEnvironment(ctx, access.Token, now); err != nil || len(env.Services) != len(saved.Services) || env.Services[0].ServiceID != saved.Services[0].ServiceID {
			t.Fatal("pooled task failed to reconcile its assignment", err)
		}
		var restricted bool
		if err := runtime.QueryRow(ctx, `SELECT NOT has_table_privilege('control.integration_installations','UPDATE,DELETE,TRUNCATE')
			AND NOT has_column_privilege('control.integration_installations','launcher_arn','UPDATE')
			AND NOT has_column_privilege('control.integration_assignments','integration_id','UPDATE')
			AND NOT has_column_privilege('control.integration_publishers','key_id','UPDATE')
			AND NOT has_table_privilege('control.integration_publisher_scopes','UPDATE,DELETE,TRUNCATE')
			AND NOT has_column_privilege('control.publisher_activations','integration_id','UPDATE')`).Scan(&restricted); err != nil || !restricted {
			t.Fatal("runtime can rewrite installation, assignment or activation identities", err)
		}
	}
	// both a skipped upgrade and an adjacent upgrade must preserve runtime
	// grants. even a role with broad default privileges cannot reopen a run.
	withdraw := controlstatedb.WithdrawServiceRunParams{
		ServiceRunID: "srun_0123456789ABCDEFGHIJKL", WithdrawnAt: timestamptz(now), DrainUntil: timestamptz(now.Add(time.Hour)),
	}
	if err := controlstatedb.New(reopened.pool).WithdrawServiceRun(ctx, withdraw); err != nil {
		t.Fatal("pooled role cannot withdraw an existing run", err)
	}
	var protected bool
	if err := runtime.QueryRow(ctx, `SELECT NOT has_table_privilege('control.service_run_withdrawals','UPDATE,DELETE,TRUNCATE')
		FROM control.service_run_withdrawals WHERE service_run_id=$1 AND drain_until=$2`, withdraw.ServiceRunID, withdraw.DrainUntil).Scan(&protected); err != nil || !protected {
		t.Fatal("withdrawal missing or mutable through the serving role", err)
	}
	oldRead(runtime)
	// an old writer still updates through the new triggers; a reopened runtime
	// can run the new projection with its existing table grants.
	if _, err := runtime.Exec(ctx, `UPDATE control.publisher_grants SET expires_at=$1 WHERE id='grant'`, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := runtime.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control.read_dependency_versions WHERE topic='ingress' AND bucket=(hashtext('grant')&255))`).Scan(&recorded); err != nil || !recorded {
		t.Fatal("missing grant invalidation", err)
	}
	if _, err := controlstatedb.New(reopened.pool).ListIngressServiceRuns(ctx, controlstatedb.ListIngressServiceRunsParams{
		RunIds: []string{"srun_0123456789ABCDEFGHIJKL"}, Now: timestamptz(now),
	}); err != nil {
		t.Fatal("runtime cannot read ingress projection", err)
	}
	changes, err := reopened.CompareConnectorPeerWatchVersions(ctx, []ConnectorPeerWatchVersion{{RunID: "srun_0123456789ABCDEFGHIJKL"}})
	if err != nil || len(changes) != 1 || changes[0].Revision != -1 {
		t.Fatal("watch on prepared run after migration", changes, err)
	}
	if err := reopened.pool.QueryRow(ctx, `SELECT control.publisher_alias_dns_until(e,$2) IS NOT NULL
		FROM control.service_endpoints e WHERE e.hostname=$1`, aliasHost, now).Scan(&recorded); err != nil || !recorded {
		t.Fatal("older runtime cannot check alias DNS after migration", err)
	}
	var legacyExact bool
	if err := pool.QueryRow(ctx, `SELECT NOT wildcard_dns AND dns_automation AND dns_state='published'
	    FROM control.service_endpoints WHERE hostname=$1 AND publisher_identity_id='publisher'`, aliasHost).Scan(&legacyExact); err != nil || !legacyExact {
		t.Fatal("migration converted a legacy publisher hostname", err)
	}
	if _, found, err := d.ClaimServiceEndpointDNSWork(ctx, "next-worker", now, time.Minute); found || err != nil {
		t.Fatal("upgrade discarded the current work lease", found, err)
	}
	now = now.Add(time.Minute)
	work, found, err := d.ClaimServiceEndpointDNSWork(ctx, "next-worker", now, time.Minute)
	if err != nil || !found || work.Hostname != retiredHost || work.State != ServiceEndpointDNSRemoving ||
		work.ConsecutiveErrors != 0 || work.Attempts != 100 || work.Epoch != 100 || work.Revision != 23 || work.LastError != "server.dns_failed" {
		t.Fatal("upgrade did not preserve work or fabricated an error streak", found, work, err)
	}
	stale := work
	stale.Worker, stale.Epoch = "old-worker", 99
	if _, err := d.SaveServiceEndpointDNSWork(ctx, stale, now); !errors.Is(err, ErrServiceEndpointDNSWorkStale) {
		t.Fatal("pre-upgrade owner wrote after reassignment", err)
	}
	work.AvailableAt = now.Add(time.Second)
	if saved, err := d.SaveServiceEndpointDNSWork(ctx, work, now); err != nil || saved.ConsecutiveErrors != 1 {
		t.Fatal("first post-upgrade failure did not start a new streak", saved, err)
	}
	now = now.Add(time.Second)
	work, found, err = d.ClaimServiceEndpointDNSWork(ctx, "cleanup", now, time.Minute)
	if err != nil || !found || work.ConsecutiveErrors != 1 {
		t.Fatal("removal lost its new streak", found, work, err)
	}
	work.State, work.LastError, work.AvailableAt = ServiceEndpointDNSRemoved, "", time.Time{}
	if saved, err := d.SaveServiceEndpointDNSWork(ctx, work, now); err != nil || saved.ConsecutiveErrors != 0 {
		t.Fatal("successful removal did not reset the streak", saved, err)
	}
}
