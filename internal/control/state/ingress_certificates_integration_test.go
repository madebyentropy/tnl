package state

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
)

func TestIntegrationIngressCertificateMigrationAndLifecycle(t *testing.T) {
	for _, version := range []int64{1, 15} {
		t.Run(fmt.Sprintf("from-v%d", version), func(t *testing.T) {
			_, direct, runtime, previous := publisherHistoryMigrationFixture(t, version)
			ctx := t.Context()
			before := publisherHistoryMigrationSnapshot(t, previous)
			checkPreviousPublisherHistoryLookups(t, previous)
			if err := Migrate(ctx, direct); err != nil {
				t.Fatal(err)
			}
			checkPreviousPublisherHistoryLookups(t, previous)
			if _, err := previous.Exec(ctx, `UPDATE control.teams SET display_name=display_name WHERE id='old-team'`); err != nil {
				t.Fatal("old writer failed", err)
			}
			d, err := Open(ctx, runtime, testStorageKey, "", naming.ManagedURLModeGenerated)
			if err != nil {
				t.Fatal("reopen after migration", err)
			}
			defer d.Close()
			if err := d.Readiness(ctx); err != nil {
				t.Fatal(err)
			}
			if publisherHistoryMigrationSnapshot(t, d.pool) != before {
				t.Fatal("migration changed publisher credentials")
			}
			const origin = "https://ingress.example.test"
			if err := d.ConfigureIngressCertificates(ctx, map[string]string{origin: PrimaryIngressPoolID}, true); err != nil {
				t.Fatal("runtime cannot configure ingress certificate", err)
			}
			now := time.Now().UTC()
			account, err := d.EnsureACMEAccount(ctx, "https://acme.example.test/directory", "operator@example.test", now)
			if err != nil {
				t.Fatal(err)
			}
			lease := registerTestIngress(t, d, now)
			if _, err := d.GetIngressTransportCertificate(ctx, origin, lease.IngressLeaseIdentity); !errors.Is(err, ErrIngressCertificateUnavailable) {
				t.Fatal("missing material was ready", err)
			}
			if created, err := d.PrepareIngressCertificateOrder(ctx, account.ID, now, time.Hour); err != nil || !created {
				t.Fatal("prepare", created, err)
			}
			if created, err := d.PrepareIngressCertificateOrder(ctx, account.ID, now, time.Hour); err != nil || created {
				t.Fatal("duplicate work", created, err)
			}
			work, found, err := d.ClaimIngressCertificateOrderWork(ctx, "ingress-worker", now, time.Minute)
			if err != nil || !found || work.RelayServiceID != "" || work.IngressPoolID != PrimaryIngressPoolID {
				t.Fatal("claim", found, err)
			}
			names, err := work.Identifiers()
			if err != nil || len(names) != 1 || names[0] != "ingress.example.test" {
				t.Fatal("expanded ingress certificate scope", names, err)
			}
			var stored []byte
			if err := d.pool.QueryRow(ctx, `SELECT private_key_ciphertext FROM control.ingress_certificate_orders WHERE id=$1`, work.ID).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(stored, work.PrivateKeyPEM) || bytes.Contains(stored, []byte("BEGIN PRIVATE KEY")) {
				t.Fatal("persisted unencrypted key")
			}
			pem, notBefore, after := issueRelayOrderCertificate(t, work, now)
			renew := notBefore.Add(after.Sub(notBefore) * 2 / 3)
			work.State, work.CertificatePEM, work.NotBefore, work.NotAfter, work.RenewAt, work.AvailableAt = "complete", pem, &notBefore, &after, &renew, renew
			if _, err := d.SaveIngressCertificateOrderWork(ctx, work, now); err != nil {
				t.Fatal("install", err)
			}
			if _, err := d.SaveIngressCertificateOrderWork(ctx, work, now); !errors.Is(err, ErrRelayCertificateWorkStale) {
				t.Fatal("stale worker committed", err)
			}
			certificate, err := d.GetIngressTransportCertificate(ctx, origin, lease.IngressLeaseIdentity)
			if err != nil || !bytes.Equal(certificate.CertificatePEM, pem) || !bytes.Equal(certificate.PrivateKeyPEM, work.PrivateKeyPEM) {
				t.Fatal("delivery differs", err)
			}
			for _, change := range []func(*IngressLeaseIdentity){
				func(l *IngressLeaseIdentity) { l.IngressRunID = "other" },
				func(l *IngressLeaseIdentity) { l.IngressLeaseRevision++ },
				func(l *IngressLeaseIdentity) { l.IngressID = "other" },
			} {
				bad := lease.IngressLeaseIdentity
				change(&bad)
				if _, err := d.GetIngressTransportCertificate(ctx, origin, bad); !errors.Is(err, ErrIngressCertificateUnavailable) {
					t.Fatal("wrong lease received key", err)
				}
			}
			if _, err := d.GetIngressTransportCertificate(ctx, "https://other.example.test", lease.IngressLeaseIdentity); !errors.Is(err, ErrIngressCertificateUnavailable) {
				t.Fatal("unconfigured origin received key", err)
			}
			if created, err := d.PrepareIngressCertificateOrder(ctx, account.ID, now, time.Hour); err != nil || created {
				t.Fatal("early renewal", created, err)
			}
			if created, err := d.PrepareIngressCertificateOrder(ctx, account.ID, renew, time.Hour); err != nil || !created {
				t.Fatal("renewal not scheduled", created, err)
			}
			var excess bool
			if err := d.pool.QueryRow(ctx, `SELECT has_schema_privilege(current_user,'control','CREATE') OR has_table_privilege(current_user,'control.ingress_certificates','DELETE')`).Scan(&excess); err != nil || excess {
				t.Fatal("excess runtime grants", excess, err)
			}
		})
	}
}

func TestIntegrationIngressCertificateWorkFencesAndIndependentProgress(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "ingress_certificate_locks")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	work := ingressCertificateWorkFixture(t, d, now, "https://a.example.test", "https://b.example.test")
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := gate.Exec(ctx, `SELECT origin FROM control.ingress_certificates WHERE origin=$1 FOR UPDATE`, work[0].IngressOrigin); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	workers := newIntegrationWorkers(t, cancel)
	workers.Go(func() {
		_, err := d.SaveIngressCertificateOrderWork(ctx, work[0], now)
		done <- err
	})
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
	// a different origin, even in the same pool, makes progress independently.
	independent, stop := context.WithTimeout(ctx, time.Second)
	other, err := d.SaveIngressCertificateOrderWork(independent, work[1], now)
	stop()
	if err != nil || other.OrderRevision != work[1].OrderRevision+1 || other.WorkerID != "" {
		t.Fatal("unrelated certificate work blocked or retained its lease", err)
	}
	if _, err := d.SaveIngressCertificateOrderWork(ctx, work[1], now); !errors.Is(err, ErrRelayCertificateWorkStale) {
		t.Fatal("old revision saved twice", err)
	}
	// expire the durable lease while its worker waits on the certificate row.
	if _, err := gate.Exec(ctx, `UPDATE control.ingress_certificate_orders SET work_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, work[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrRelayCertificateWorkStale) {
		t.Fatal("worker saved after its lease expired during the wait", err)
	}
	var revision int64
	if err := d.pool.QueryRow(ctx, `SELECT order_revision FROM control.ingress_certificate_orders WHERE id=$1`, work[0].ID).Scan(&revision); err != nil || revision != int64(work[0].OrderRevision) {
		t.Fatal("stale save changed the order", revision, err)
	}
}

func TestIntegrationIngressCertificateStorageKeyRotation(t *testing.T) {
	d, databaseURL, now := newControlStateIntegrationDatabaseWithURL(t, "ingress_certificate_rotation")
	ctx := t.Context()
	work := ingressCertificateWorkFixture(t, d, now, "https://a.example.test", "https://b.example.test")
	lease := registerTestIngress(t, d, now)
	certificate, before, after := issueRelayOrderCertificate(t, work[0], now)
	renew := before.Add(after.Sub(before) * 2 / 3)
	work[0].State, work[0].CertificatePEM, work[0].NotBefore, work[0].NotAfter, work[0].RenewAt = "complete", certificate, &before, &after, &renew
	if _, err := d.SaveIngressCertificateOrderWork(ctx, work[0], now); err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	rotating, err := Open(ctx, databaseURL, key, testStorageKey, naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer rotating.Close()
	if err := rotating.CompleteStorageKeyRotation(ctx); err != nil {
		t.Fatal(err)
	}
	if remaining, err := rotating.countPreviousStorageSecrets(ctx); err != nil || remaining != 0 {
		t.Fatal("rotation omitted ingress keys", remaining, err)
	}
	reopened, err := Open(ctx, databaseURL, key, "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.GetIngressTransportCertificate(ctx, work[0].IngressOrigin, lease.IngressLeaseIdentity)
	if err != nil || !bytes.Equal(got.CertificatePEM, certificate) || !bytes.Equal(got.PrivateKeyPEM, work[0].PrivateKeyPEM) {
		t.Fatal("new-key-only certificate delivery failed", err)
	}
	order, found, err := reopened.ClaimIngressCertificateOrderWork(ctx, "recovered", now.Add(time.Minute), time.Minute)
	if err != nil || !found || order.ID != work[1].ID || !bytes.Equal(order.PrivateKeyPEM, work[1].PrivateKeyPEM) {
		t.Fatal("new-key-only order recovery failed", found, err)
	}
}

func ingressCertificateWorkFixture(t *testing.T, d *Database, now time.Time, origins ...string) []InfrastructureCertificateOrderWork {
	t.Helper()
	account, err := d.EnsureACMEAccount(t.Context(), "https://acme.example.test/directory", "operator@example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	var result []InfrastructureCertificateOrderWork
	for _, origin := range origins {
		if err := d.ConfigureIngressCertificates(t.Context(), map[string]string{origin: PrimaryIngressPoolID}, true); err != nil {
			t.Fatal(err)
		}
		if created, err := d.PrepareIngressCertificateOrder(t.Context(), account.ID, now, time.Hour); err != nil || !created {
			t.Fatal("prepare ingress order", created, err)
		}
		work, found, err := d.ClaimIngressCertificateOrderWork(t.Context(), "worker", now, time.Minute)
		if err != nil || !found || work.IngressOrigin != origin {
			t.Fatal("claim ingress order", found, err)
		}
		result = append(result, work)
	}
	return result
}
