package state

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/madebyentropy/tnl/internal/control/storagekey"
	"github.com/madebyentropy/tnl/internal/naming"
)

// these are the actual pre-v17 claim statements, with sqlc arguments replaced
// by positional parameters. keep their broad state predicate and original
// scheduling/lease fields: the exclusion must work without changing old SQL.
const previousRelayCertificateClaim = `
WITH candidate AS (
    SELECT id FROM control.relay_certificate_orders
    WHERE state NOT IN ('complete', 'failed')
      AND available_at <= $3
      AND (work_owner IS NULL OR work_expires_at <= $3)
    ORDER BY available_at, id FOR UPDATE SKIP LOCKED LIMIT 1
)
UPDATE control.relay_certificate_orders AS orders
SET work_owner=$1,work_epoch=orders.work_epoch+1,work_expires_at=$2,
    attempts=orders.attempts+1,updated_at=GREATEST(orders.updated_at,$3)
FROM candidate WHERE orders.id=candidate.id RETURNING orders.*`

const previousIngressCertificateClaim = `
WITH candidate AS (
    SELECT id FROM control.ingress_certificate_orders WHERE state NOT IN ('complete','failed')
      AND available_at<=$3 AND (work_owner IS NULL OR work_expires_at<=$3)
    ORDER BY available_at,id FOR UPDATE SKIP LOCKED LIMIT 1
)
UPDATE control.ingress_certificate_orders o SET work_owner=$1,
    work_epoch=o.work_epoch+1,work_expires_at=$2,
    attempts=o.attempts+1,updated_at=GREATEST(o.updated_at,$3)
FROM candidate WHERE o.id=candidate.id RETURNING o.*`

func TestIntegrationInfrastructureCertificateMigrationAndLegacyExclusion(t *testing.T) {
	for _, prior := range []int64{14, 16} {
		t.Run(fmt.Sprintf("from-v%d", prior), func(t *testing.T) {
			_, direct, runtime, previous := publisherHistoryMigrationFixture(t, prior)
			key, err := storagekey.New(testStorageKey, "")
			if err != nil {
				t.Fatal(err)
			}
			// only unchanged pre-v17 preparation operations run before migration.
			// the original prepared claim SQL stays on this old runtime pool.
			legacy := &Database{pool: previous, storageKey: key}
			ctx := t.Context()
			now := time.Now().UTC().Truncate(time.Microsecond)
			account, err := legacy.EnsureACMEAccount(ctx, "https://acme.example.test/directory", "operator@example.test", now)
			if err != nil {
				t.Fatal(err)
			}
			registration := relayLifecycleRegistration("migration-cert")
			registration.ConnectorTLSServerName = "node." + registration.TLSServerName
			registration.ConnectorAddress = registration.ConnectorTLSServerName + ":443"
			if _, err := legacy.RegisterRelay(ctx, registration, now, time.Hour); err != nil {
				t.Fatal(err)
			}
			if created, err := legacy.PrepareRelayCertificateOrder(ctx, account.ID, now, time.Hour); err != nil || !created {
				t.Fatal("prepare old relay", created, err)
			}
			queries := []string{previousRelayCertificateClaim}
			if prior == 16 {
				if err := legacy.ConfigureIngressCertificates(ctx, map[string]string{"https://rtt.example.test": "ingress-a"}, true); err != nil {
					t.Fatal(err)
				}
				if created, err := legacy.PrepareIngressCertificateOrder(ctx, account.ID, now, time.Hour); err != nil || !created {
					t.Fatal("prepare old ingress", created, err)
				}
				queries = append(queries, previousIngressCertificateClaim)
			}
			for _, query := range queries {
				if !claimPreviousCertificate(t, previous, query, now) {
					t.Fatal("old worker did not claim legacy order")
				}
			}
			before := infrastructureCertificateSnapshot(t, previous, prior == 16)
			if err := Migrate(ctx, direct); err != nil {
				t.Fatal(err)
			}
			if infrastructureCertificateSnapshot(t, previous, prior == 16) != before {
				t.Fatal("migration changed old orders, keys or credentials")
			}
			checkPreviousPublisherHistoryLookups(t, previous)
			d, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if err := d.Readiness(ctx); err != nil {
				t.Fatal(err)
			}
			if _, found, err := d.ClaimRelayCertificateOrderWork(ctx, "new-control", now, time.Minute); err != nil || found {
				t.Fatal("adopted an order while the old claim was live", found, err)
			}
			// an old writer remains usable after migration and persists its
			// single-authorization payload before the new worker adopts it.
			expires := now.Add(time.Hour)
			legacyDigest := sha256.Sum256([]byte("legacy-token.thumbprint"))
			for index := range queries {
				table := "relay_certificate_orders"
				if index == 1 {
					table = "ingress_certificate_orders"
				}
				if _, err := previous.Exec(ctx, `UPDATE control.`+table+` SET
					state='presented',authorization_url='https://acme.example.test/authz/legacy',
					authorization_expires_at=$1,challenge_url='https://acme.example.test/challenge/legacy',
					challenge_token='legacy-token',challenge_digest=$2,presentation_reference='legacy-presentation'
					WHERE work_owner='old-control'`, expires, legacyDigest[:]); err != nil {
					t.Fatal("old writer stopped working", err)
				}
			}
			at := now.Add(2 * time.Minute)
			for index := range queries {
				claim := d.ClaimRelayCertificateOrderWork
				save := d.SaveRelayCertificateOrderWork
				if index == 1 {
					claim, save = d.ClaimIngressCertificateOrderWork, d.SaveIngressCertificateOrderWork
				}
				work, found, err := claim(ctx, "new-control", at, time.Minute)
				if err != nil || !found || work.State != "presented" || work.ChallengeToken != "legacy-token" || work.PresentationReference != "legacy-presentation" || !work.AuthorizationExpiresAt.Equal(expires) {
					t.Fatal("adoption lost the legacy payload", found, err)
				}
				if _, found, err := claim(ctx, "other-control", at, time.Minute); err != nil || found {
					t.Fatal("two controls acquired the same order", found, err)
				}
				names, err := work.Identifiers()
				if err != nil {
					t.Fatal(err)
				}
				for authIndex, name := range names {
					authorization := ACMEAuthorizationWork{
						Identifier: name, AuthorizationURL: fmt.Sprintf("https://acme.example.test/authz/%d", authIndex),
						ChallengeType: "dns-01", ChallengeURL: fmt.Sprintf("https://acme.example.test/challenge/%d", authIndex),
						ChallengeToken: fmt.Sprintf("fixture-token-%d", authIndex), ChallengeDigest: sha256.Sum256([]byte(name)),
						PresentationReference: fmt.Sprintf("fixture-presentation-%d", authIndex), State: "presenting",
						AvailableAt: at, ExpiresAt: &expires, CreatedAt: at, UpdatedAt: at,
					}
					if name == work.TLSServerName {
						authorization.AuthorizationURL, authorization.ChallengeURL = work.AuthorizationURL, work.ChallengeURL
						authorization.ChallengeToken, authorization.ChallengeDigest = work.ChallengeToken, work.ChallengeDigest
						authorization.PresentationReference = work.PresentationReference
					}
					work.Authorizations = append(work.Authorizations, authorization)
				}
				work.State, work.AvailableAt = "presenting", at.Add(time.Second)
				saved, err := save(ctx, work, at)
				if err != nil || !reflect.DeepEqual(saved.Authorizations, work.Authorizations) || !saved.AvailableAt.Equal(work.AvailableAt) {
					t.Fatal("runtime could not save finite progress", err)
				}
				loadChallenge := d.GetRelayDNSChallengeContext
				if index == 1 {
					loadChallenge = d.GetIngressDNSChallengeContext
				}
				challenge, err := loadChallenge(ctx, work.ID)
				if err != nil {
					t.Fatal(err)
				}
				active := map[[32]byte]bool{}
				for _, presentation := range challenge.Presentations {
					if presentation.Active {
						active[presentation.ChallengeDigest] = true
					}
				}
				for _, authorization := range work.Authorizations {
					if !active[authorization.ChallengeDigest] {
						t.Fatal("DNS context omitted a required complete-set value")
					}
				}
				snapshot := infrastructureCertificateSnapshot(t, previous, true)
				for _, oldAt := range []time.Time{at.Add(2 * time.Minute), at.Add(24 * time.Hour)} {
					if claimPreviousCertificate(t, previous, queries[index], oldAt) {
						t.Fatal("old-only control claimed adopted work")
					}
				}
				if infrastructureCertificateSnapshot(t, previous, true) != snapshot {
					t.Fatal("old-only attempts changed adopted work")
				}
				reopened, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
				if err != nil {
					t.Fatal(err)
				}
				var recovered InfrastructureCertificateOrderWork
				if index == 0 {
					recovered, found, err = reopened.ClaimRelayCertificateOrderWork(ctx, "restarted", at.Add(time.Second), time.Minute)
				} else {
					recovered, found, err = reopened.ClaimIngressCertificateOrderWork(ctx, "restarted", at.Add(time.Second), time.Minute)
				}
				if err != nil || !found || !reflect.DeepEqual(recovered.Authorizations, work.Authorizations) || recovered.WorkEpoch <= work.WorkEpoch {
					t.Fatal("restart lost durable batch work", found, err)
				}
				withoutSet := recovered
				withoutSet.Authorizations = nil
				if _, err := save(ctx, withoutSet, at.Add(time.Second)); !errors.Is(err, ErrRelayCertificateWorkInvalid) {
					t.Fatal("a worker erased the durable complete authorization set", err)
				}
				recovered.Authorizations[0].State = "presented"
				recovered.Authorizations[0].PresentedAt = timePointerForCertificateTest(at)
				advanced, err := save(ctx, recovered, at.Add(time.Second))
				if err != nil || advanced.Authorizations[0].State != "presented" {
					t.Fatal("reloading the previous snapshot erased new authorization progress", err)
				}
				if _, err := save(ctx, work, at.Add(time.Second)); !errors.Is(err, ErrRelayCertificateWorkStale) {
					t.Fatal("stale worker changed the authorization set", err)
				}
				reopened.Close()
			}
			var excess bool
			if err := d.pool.QueryRow(ctx, `SELECT has_table_privilege(current_user,'control.infrastructure_certificate_progress','DELETE')
				OR has_schema_privilege(current_user,'control','CREATE')`).Scan(&excess); err != nil || excess {
				t.Fatal("migration granted excessive runtime authority", excess, err)
			}
			digest := sha256.Sum256([]byte("cache"))
			if err := d.PrepareDNSChallengeCache(ctx, "Z1", "_acme-challenge.example.test", digest, 900*time.Second); err != nil {
				t.Fatal(err)
			}
			if err := d.SaveDNSChallengeChange(ctx, "Z1", "_acme-challenge.example.test", digest, "change-1", at); err != nil {
				t.Fatal(err)
			}
			receipt, found, err := d.GetDNSChallengeChange(ctx, "Z1", "_acme-challenge.example.test")
			if err != nil || !found || !receipt.CachePrepared {
				t.Fatal("runtime cannot read the prepared receipt", receipt, found, err)
			}
			deadline, err := d.ConfirmDNSChallengeCache(ctx, "Z1", "_acme-challenge.example.test", digest, "change-1", at)
			if err != nil || !deadline.Equal(at.Add(900*time.Second)) {
				t.Fatal("runtime cache deadline", deadline, err)
			}
			if err := d.PrepareDNSChallengeCache(ctx, "Z1", "_acme-challenge.example.test", digest, time.Minute); err != nil {
				t.Fatal(err)
			}
			again, err := d.ConfirmDNSChallengeCache(ctx, "Z1", "_acme-challenge.example.test", digest, "change-1", at.Add(time.Minute))
			if err != nil || !again.Equal(deadline) {
				t.Fatal("idempotent cache observation postponed the deadline", again, err)
			}
		})
	}
}

func timePointerForCertificateTest(now time.Time) *time.Time { return &now }

func TestIntegrationInfrastructureAdoptionRejectsExpiredClaim(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "certificate_adoption_expiry")
	ctx := t.Context()
	account, err := d.EnsureACMEAccount(ctx, "https://acme.example.test/directory", "operator@example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RegisterRelay(ctx, relayLifecycleRegistration("expired-adoption"), now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PrepareRelayCertificateOrder(ctx, account.ID, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	expired := now.Add(-3 * time.Minute)
	if _, err := d.pool.Exec(ctx, `UPDATE control.relay_certificate_orders SET available_at=$1`, expired); err != nil {
		t.Fatal(err)
	}
	before := infrastructureCertificateSnapshot(t, d.pool, true)
	if _, _, err := d.ClaimRelayCertificateOrderWork(ctx, "expired-control", expired, time.Second); !errors.Is(err, ErrRelayCertificateWorkStale) {
		t.Fatal("an already expired claim adopted work", err)
	}
	if infrastructureCertificateSnapshot(t, d.pool, true) != before {
		t.Fatal("failed adoption changed the legacy order")
	}
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.infrastructure_certificate_progress`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed adoption left an orphan schedule", count, err)
	}
	if !claimPreviousCertificate(t, d.pool, previousRelayCertificateClaim, now) {
		t.Fatal("failed adoption stranded work from legacy workers")
	}
}

func claimPreviousCertificate(t *testing.T, pool *pgxpool.Pool, query string, now time.Time) bool {
	t.Helper()
	rows, err := pool.Query(t.Context(), query, "old-control", now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := rows.Next()
	if found {
		if _, err := rows.Values(); err != nil {
			t.Fatal(err)
		}
	}
	if rows.Next() {
		t.Fatal("old query claimed more than one order")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

func infrastructureCertificateSnapshot(t *testing.T, pool *pgxpool.Pool, ingress bool) string {
	t.Helper()
	query := `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM control.relay_certificate_orders o),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM control.acme_accounts a))::text`
	if ingress {
		query = `SELECT jsonb_build_array(
			(SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM control.relay_certificate_orders o),
			(SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM control.ingress_certificate_orders o),
			(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM control.acme_accounts a))::text`
	}
	var snapshot string
	if err := pool.QueryRow(t.Context(), query).Scan(&snapshot); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	return snapshot
}
