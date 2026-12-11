package state

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/control/storagekey"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/certificateidentity"
	"github.com/madebyentropy/tnl/internal/security/credentials"
)

func TestIntegrationCertificateChallengeReuseMigrationRuntimeOverlap(t *testing.T) {
	for _, prior := range []int64{16, 17} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			direct, runtime, legacy, f := certificateChallengeMigrationFixture(t, prior)
			ctx, now := t.Context(), f.now
			first := createPlanIssuanceWork(t, legacy, now, f.run, f.prepared.CertificatePlan, false, reusedPendingCAOrder)
			closeCertificateMigrationRun(t, f, now)
			now = now.Add(time.Second)
			cleanup, found, err := legacy.ClaimACMEOrderWork(ctx, "previous-cleanup", now, time.Minute)
			if err != nil || !found || cleanup.ID != first.ID || cleanup.State != "canceled" {
				t.Fatal("old cleanup claim", found, err)
			}
			cleanup.Authorizations[0].State, cleanup.Authorizations[0].CleanupCompletedAt = "complete", &now
			cleanup.AvailableAt = now
			if _, err := legacy.SaveACMEOrderWork(ctx, cleanup, now); err != nil {
				t.Fatal("old cleanup save", err)
			}
			retained := retainedCertificateReuseSnapshot(t, legacy, first.ID)
			credentials := publisherHistoryMigrationSnapshot(t, legacy.pool)
			now = now.Add(time.Second)
			startCertificateMigrationRun(t, &f, "previous-replacement", now)
			second, err := legacy.CreateServiceCertificateIssuance(ctx, f.service.ID, f.run.RunID, f.run.Token,
				first.Account.DirectoryURL, "second", f.run.RunNumber, newTestIssuanceCSR(t, f), now)
			if err != nil {
				t.Fatal(err)
			}
			next, found, err := legacy.ClaimACMEOrderWork(ctx, "previous-discovery", now, time.Minute)
			if err != nil || !found || next.ID != second.ID {
				t.Fatal("old replacement claim", found, err)
			}
			next.State, next.OrderURL, next.FinalizeURL, next.AvailableAt = "authorizing", first.OrderURL, first.FinalizeURL, now
			if _, err := legacy.SaveACMEOrderWork(ctx, next, now); err != nil {
				t.Fatal(err)
			}
			next, found, err = legacy.ClaimACMEOrderWork(ctx, "previous-discovery", now, time.Minute)
			if err != nil || !found || next.ID != second.ID {
				t.Fatal("old discovery claim", found, err)
			}
			authorization := first.Authorizations[0]
			authorization.ID, authorization.Revision, authorization.PresentationReference = "", 0, ""
			next.Authorizations = []ACMEAuthorizationWork{authorization}
			_, err = legacy.SaveACMEOrderWork(ctx, next, now)
			var collision *pgconn.PgError
			if !errors.As(err, &collision) || collision.Code != "23505" || collision.ConstraintName != "acme_authorizations_challenge_url_key" {
				t.Fatal("old schema did not reproduce the pending CA challenge collision", err)
			}
			// certificate order and authorization SQL is unchanged from the old
			// binary. keep this pool and its prepared statements across migration.
			connections := legacy.pool.Stat().NewConnsCount()
			if err := Migrate(ctx, direct); err != nil {
				t.Fatal(err)
			}
			if err := legacy.Readiness(ctx); err != nil {
				t.Fatal("existing runtime pool is not ready on the newer schema", err)
			}
			saved, err := legacy.SaveACMEOrderWork(ctx, next, now)
			if err != nil {
				t.Fatal("previous prepared writer cannot store the reused challenge", err)
			}
			assertIndependentReusedAuthorizations(t, first, saved)
			if retainedCertificateReuseSnapshot(t, legacy, first.ID) != retained ||
				publisherHistoryMigrationSnapshot(t, legacy.pool) != credentials {
				t.Fatal("migration or reused challenge changed retained history or credentials")
			}
			if legacy.pool.Stat().NewConnsCount() != connections {
				t.Fatal("old prepared operations did not survive on their existing pool connections")
			}
			current, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
			if err != nil {
				t.Fatal(err)
			}
			defer current.Close()
			if err := current.Readiness(ctx); err != nil {
				t.Fatal(err)
			}
			// a new writer can advance old work, then an old writer can clean
			// the new row without selecting another row by its shared CA URL.
			work, found, err := current.ClaimACMEOrderWork(ctx, "new-control", now, time.Minute)
			if err != nil || !found || work.ID != saved.ID {
				t.Fatal("new writer could not claim the old writer's reused authorization", found, err)
			}
			work.State, work.Authorizations[0].State, work.AvailableAt = "canceled", "cleaning", now
			if _, err := current.SaveACMEOrderWork(ctx, work, now); err != nil {
				t.Fatal(err)
			}
			work, found, err = legacy.ClaimACMEOrderWork(ctx, "old-control-cleanup", now, time.Minute)
			if err != nil || !found || work.ID != saved.ID || work.Authorizations[0].ID != saved.Authorizations[0].ID {
				t.Fatal("old cleanup could not read the new writer's row", found, err)
			}
			work.Authorizations[0].State, work.Authorizations[0].CleanupCompletedAt = "complete", &now
			if _, err := legacy.SaveACMEOrderWork(ctx, work, now); err != nil {
				t.Fatal("old cleanup save failed after new writes", err)
			}
			if retainedCertificateReuseSnapshot(t, legacy, first.ID) != retained {
				t.Fatal("cleanup of the reused challenge changed the original retained row")
			}
			// scoped challenge uniqueness and local presentation uniqueness remain.
			for _, test := range []struct{ name, challenge, presentation, constraint string }{
				{"same-order", first.Authorizations[0].ChallengeURL, "distinct-presentation", "acme_authorizations_order_challenge_key"},
				{"presentation", "https://acme.example.test/challenge/distinct", first.Authorizations[0].PresentationReference, "acme_authorizations_presentation_reference_key"},
			} {
				_, err := legacy.pool.Exec(ctx, `INSERT INTO control.acme_authorizations
					(id,order_id,identifier,authorization_url,challenge_type,challenge_url,challenge_token,
					challenge_digest,presentation_reference,state,available_at,expires_at,created_at,updated_at)
					SELECT $2,order_id,'distinct.example.test','https://acme.example.test/authz/distinct',challenge_type,
					$3,challenge_token,challenge_digest,$4,'presenting',available_at,expires_at,created_at,updated_at
					FROM control.acme_authorizations WHERE id=$1`, first.Authorizations[0].ID, test.name, test.challenge, test.presentation)
				var invalid *pgconn.PgError
				if !errors.As(err, &invalid) || invalid.Code != "23505" || invalid.ConstraintName != test.constraint {
					t.Fatal("migration lost required scoped uniqueness", test.name, err)
				}
			}
		})
	}
}

func TestIntegrationCertificateChallengeReuseMigrationRetriesPartialBuild(t *testing.T) {
	for _, test := range []struct {
		name, lock string
		invalid    bool
		cancel     bool
	}{
		{"index-build", "ROW EXCLUSIVE", true, false},
		{"constraint-cutover", "ACCESS SHARE", false, false},
		{"cancellation", "ROW EXCLUSIVE", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			direct, _, legacy, f := certificateChallengeMigrationFixture(t, 17)
			first := createPlanIssuanceWork(t, legacy, f.now, f.run, f.prepared.CertificatePlan, false, reusedPendingCAOrder)
			before := retainedCertificateReuseSnapshot(t, legacy, first.ID)
			held, err := legacy.pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, held)
			if _, err := held.Exec(t.Context(), `LOCK TABLE control.acme_authorizations IN `+test.lock+` MODE`); err != nil {
				t.Fatal(err)
			}
			if test.cancel {
				calling, stop := context.WithCancel(t.Context())
				workers := newIntegrationWorkers(t, stop)
				defer workers.stop()
				done := make(chan error, 1)
				workers.Go(func() { done <- Migrate(calling, direct) })
				waitForPostgresBlock(t, t.Context(), legacy, int32(held.Conn().PgConn().PID()), done)
				stop()
				if err := awaitIntegrationResult(t, t.Context(), done); !errors.Is(err, context.Canceled) {
					t.Fatal("migration lost caller cancellation", err)
				}
			} else {
				err = Migrate(t.Context(), direct)
				var blocked *pgconn.PgError
				if !errors.As(err, &blocked) || blocked.Code != "55P03" {
					t.Fatal("migration did not bound its wait for an old reader or writer", err)
				}
			}
			if version, err := readSchemaVersion(t.Context(), legacy.pool); err != nil || version != 17 {
				t.Fatal("partial unique build advanced the schema version", version, err)
			}
			var guarded, invalid bool
			if err := legacy.pool.QueryRow(t.Context(), `SELECT
		EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='control.acme_authorizations'::regclass AND conname='acme_authorizations_challenge_url_key'),
		EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('control.acme_authorizations_order_challenge_key') AND NOT indisvalid)`).
				Scan(&guarded, &invalid); err != nil || !guarded || invalid != test.invalid {
				t.Fatal("failed migration removed the old guard or lost its partial index", guarded, invalid, err)
			}
			if _, err := legacy.pool.Exec(t.Context(), `UPDATE control.acme_authorizations SET last_error=last_error WHERE order_id=$1`, first.ID); err != nil {
				t.Fatal("partial migration blocked an ordinary old writer", err)
			}
			if retainedCertificateReuseSnapshot(t, legacy, first.ID) != before {
				t.Fatal("partial build changed existing certificate work")
			}
			if err := held.Rollback(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(t.Context(), direct); err != nil {
				t.Fatal("retry did not recover the partial scoped unique index or cutover", err)
			}
			if err := legacy.Readiness(t.Context()); err != nil {
				t.Fatal(err)
			}
			if retainedCertificateReuseSnapshot(t, legacy, first.ID) != before {
				t.Fatal("recovered migration changed certificate work, CSR, or account keys")
			}
			if err := Migrate(t.Context(), direct); err != nil {
				t.Fatal("exact migration replay failed", err)
			}
		})
	}
}

func certificateChallengeMigrationFixture(t *testing.T, prior int64) (string, string, *Database, servicePublicationFixture) {
	t.Helper()
	_, direct, runtime, previous := publisherHistoryMigrationFixture(t, prior)
	key, err := storagekey.New(testStorageKey, "")
	if err != nil {
		t.Fatal(err)
	}
	// only unchanged certificate operations run on the old schema; no schema
	// check is bypassed by a serving binary.
	legacy := &Database{pool: previous, storageKey: key, managedURLMode: naming.ManagedURLModeGenerated,
		activity: new(queryActivity), connections: new(connectionActivity), publicationAdmission: newPublicationAdmission(previous.Config().MaxConns)}
	now := time.Now().UTC().Truncate(time.Microsecond)
	session := newOIDCSession(t, legacy, now)
	f := servicePublicationFixture{database: legacy, now: now,
		service: ServiceRecord{ID: mustOpaqueID(t, opaqueid.ServicePrefix), TeamID: session.Identity.Memberships[0].TeamID},
		publisher: PublisherIdentity{ID: mustOpaqueID(t, opaqueid.PublisherIdentityPrefix),
			KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix), GrantID: mustOpaqueID(t, opaqueid.PublisherGrantPrefix)}}
	if err := previous.QueryRow(t.Context(), `SELECT id FROM control.domains WHERE kind='managed'`).Scan(&f.service.DomainID); err != nil {
		t.Fatal(err)
	}
	const hostname = "certificate-migration.tunnels.example.test"
	f.prepared.CertificatePlan = CertificatePlan{CacheKey: hostname, Scope: hostname, Identifiers: []string{hostname},
		ChallengeMethod: certificateidentity.ChallengeDNS01}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// fixed old-schema columns keep this certificate migration proof independent
	// of newer publication fields and generated full-service projections.
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO control.services
			(id,team_id,name,protocol,domain_id,certificate_hostname,certificate_scope,
			 created_by_identity_id,idempotency_key,request_digest,created_at,updated_at)
			VALUES($1,$2,'certificate-migration','http',$3,$4,$4,$5,'certificate-migration',sha256('certificate-migration'::bytea),$6,$6)`,
			[]any{f.service.ID, f.service.TeamID, f.service.DomainID, hostname, session.Identity.Identity.ID, now}},
		{`INSERT INTO control.publisher_identities(id,team_id,name,kind,created_by_identity_id,ownership,created_at)
			VALUES($1,$2,'certificate-migration','installed',$3,'team',$4)`,
			[]any{f.publisher.ID, f.service.TeamID, session.Identity.Identity.ID, now}},
		{`INSERT INTO control.publisher_identity_keys(id,publisher_identity_id,public_key,revision,created_at)
			VALUES($1,$2,$3,1,$4)`, []any{f.publisher.KeyID, f.publisher.ID, []byte(public), now}},
		{`INSERT INTO control.publisher_grants
			(id,publisher_identity_id,team_id,created_by_identity_id,kind,service_id,protocols,created_at)
			VALUES($1,$2,$3,$4,'service',$5,ARRAY['http'],$6)`,
			[]any{f.publisher.GrantID, f.publisher.ID, f.service.TeamID, session.Identity.Identity.ID, f.service.ID, now}},
	} {
		if _, err := previous.Exec(t.Context(), statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	startCertificateMigrationRun(t, &f, "first", now)
	return direct, runtime, legacy, f
}

func startCertificateMigrationRun(t *testing.T, f *servicePublicationFixture, key string, now time.Time) {
	t.Helper()
	id := mustOpaqueID(t, opaqueid.ServiceRunPrefix)
	seed, err := credentials.NewAssignmentSeed()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := f.database.storageKey.Seal(serviceAssignmentSeedContext(id), []byte(seed))
	if err != nil {
		t.Fatal(err)
	}
	token, digest := serviceRunCredential(seed, id)
	request := sha256.Sum256([]byte(key))
	plan := f.prepared.CertificatePlan
	tx, err := f.database.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, tx)
	var number int64
	if err := tx.QueryRow(t.Context(), `UPDATE control.services SET next_run_number=next_run_number+1,updated_at=$2
		WHERE id=$1 RETURNING next_run_number-1`, f.service.ID, now).Scan(&number); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `INSERT INTO control.service_runs
		(id,service_id,team_id,protocol,run_number,publisher_identity_id,publisher_grant_id,publisher_key_id,
		 idempotency_key,request_digest,preparation_expires_at,assignment_seed_ciphertext,assignment_seed_storage_key_id,
		 run_token_digest,started_at,state,certificate_cache_key,certificate_scope,certificate_identifiers,
		 certificate_domain_id,certificate_hostname,certificate_namespace,traffic_limits,
		 created_at,publisher_expires_at,serving_observed_at,serving_until)
		VALUES($1,$2,$3,'http',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'starting',$15,$16,$17,$18,$16,$16,'{}',
		 $14,$10,$14,$10)`, id, f.service.ID, f.service.TeamID, number, f.publisher.ID, f.publisher.GrantID, f.publisher.KeyID,
		key, request[:], now.Add(2*time.Minute), ciphertext, f.database.storageKey.CurrentID(), digest[:], now,
		plan.CacheKey, plan.Scope, plan.Identifiers, f.service.DomainID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.run = ServiceRunState{ServiceID: f.service.ID, RunID: id, RunNumber: number, Token: token.String()}
}

func closeCertificateMigrationRun(t *testing.T, f servicePublicationFixture, now time.Time) {
	t.Helper()
	tx, err := f.database.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, tx)
	q := controlstatedb.New(tx)
	run, err := q.LockServiceRun(t.Context(), controlstatedb.LockServiceRunParams{ID: f.run.RunID, ServiceID: f.service.ID})
	if err != nil {
		t.Fatal(err)
	}
	if count, err := closeServiceRun(t.Context(), q, run, now); err != nil || count != 1 {
		t.Fatal("previous run closure", count, err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}
