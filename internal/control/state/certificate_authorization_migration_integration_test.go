package state

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/control/storagekey"
	"github.com/madebyentropy/tnl/internal/naming"
)

func TestIntegrationCertificateChallengeReuseMigrationRuntimeOverlap(t *testing.T) {
	for _, prior := range []int64{16, 17} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			direct, runtime, legacy, f := certificateChallengeMigrationFixture(t, prior)
			ctx, now := t.Context(), f.now
			first := createPlanIssuanceWork(t, legacy, now, f.run, f.prepared.CertificatePlan, false, reusedPendingCAOrder)
			if err := legacy.CloseServiceRun(ctx, f.service.ID, f.run.RunID, f.run.Token, now); err != nil {
				t.Fatal(err)
			}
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
			f.start(t, "previous-replacement", now)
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
			// all service order and authorization SQL is unchanged from the old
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
	// only unchanged service operations run on the old schema; no schema
	// check is bypassed by a serving binary.
	legacy := &Database{pool: previous, storageKey: key, managedURLMode: naming.ManagedURLModeGenerated,
		activity: new(queryActivity), connections: new(connectionActivity), publicationAdmission: newPublicationAdmission(previous.Config().MaxConns)}
	now := time.Now().UTC().Truncate(time.Microsecond)
	f := servicePublicationFixtureWithDatabase(t, legacy, now)
	return direct, runtime, legacy, f
}
