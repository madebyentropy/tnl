package state

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
)

func TestIntegrationPublicControlCertificateRenewal(t *testing.T) {
	ctx := t.Context()
	_, direct, runtime, old := publisherHistoryMigrationFixture(t, 21)
	before := publisherHistoryMigrationSnapshot(t, old)
	if err := Migrate(ctx, direct); err != nil {
		t.Fatal(err)
	}
	checkPreviousPublisherHistoryLookups(t, old)
	if _, err := old.Exec(ctx, `UPDATE control.teams SET display_name=display_name WHERE id='old-team'`); err != nil {
		t.Fatal(err)
	}
	open := func(current, previous string) *Database {
		d, err := Open(ctx, runtime, current, previous, naming.ManagedURLModeGenerated)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
		return d
	}
	d := open(testStorageKey, "")
	if publisherHistoryMigrationSnapshot(t, d.pool) != before {
		t.Fatal("migration changed publisher history")
	}
	const host = "control.example.test"
	store := func(db *Database) *PublicControlCertificates {
		s, err := db.PublicControlCertificates(host)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first, second := store(d), store(open(testStorageKey, ""))
	now := time.Now().UTC().Truncate(time.Microsecond)
	account, err := d.EnsureACMEAccount(ctx, "https://acme.example.test/directory", "ops@example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if made, err := first.Prepare(ctx, account.ID, now, time.Hour); err != nil || !made {
		t.Fatal(made, err)
	}
	if made, err := second.Prepare(ctx, account.ID, now, time.Hour); err != nil || made {
		t.Fatal("duplicate order", err)
	}
	stale, ok, err := first.Claim(ctx, "first", now, time.Minute)
	if err != nil || !ok {
		t.Fatal("claim", err)
	}
	if _, found, err := second.Claim(ctx, "second", now, time.Minute); err != nil || found {
		t.Fatal("concurrent work", err)
	}
	now = now.Add(2 * time.Minute)
	work, ok, err := second.Claim(ctx, "second", now, time.Minute)
	if err != nil || !ok || work.ID != stale.ID {
		t.Fatal("reclaim", err)
	}
	if _, err := first.Save(ctx, stale, now); !errors.Is(err, ErrRelayCertificateWorkStale) {
		t.Fatal("accepted stale work", err)
	}
	if names, err := work.Identifiers(); err != nil || len(names) != 1 || names[0] != host {
		t.Fatal("control scope", names, err)
	}
	pem, start, end := issueRelayOrderCertificate(t, work, now)
	renew := start.Add(end.Sub(start) * 2 / 3)
	work.State, work.CertificatePEM, work.NotBefore, work.NotAfter, work.RenewAt = "complete", pem, &start, &end, &renew
	if _, err := second.Save(ctx, work, now); err != nil {
		t.Fatal("install", err)
	}
	if _, err := second.Save(ctx, work, now); !errors.Is(err, ErrRelayCertificateWorkStale) {
		t.Fatal("duplicate install", err)
	}
	var sealed []byte
	if err := d.pool.QueryRow(ctx, `SELECT ciphertext FROM control.public_control_certificates WHERE hostname=$1`, host).Scan(&sealed); err != nil || bytes.Contains(sealed, work.PrivateKeyPEM) || bytes.Contains(sealed, pem) {
		t.Fatal("unsealed certificate", err)
	}
	if made, err := first.Prepare(ctx, account.ID, renew.Add(-time.Second), time.Hour); err != nil || made {
		t.Fatal("early renewal", err)
	}
	if made, err := first.Prepare(ctx, account.ID, renew, time.Hour); err != nil || !made {
		t.Fatal("renewal", err)
	}
	newKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if err := open(newKey, testStorageKey).CompleteStorageKeyRotation(ctx); err != nil {
		t.Fatal(err)
	}
	current := store(open(newKey, ""))
	replacement, ok, err := current.Claim(ctx, "replacement", renew, time.Minute)
	if err != nil || !ok || replacement.ID == work.ID || bytes.Equal(work.PrivateKeyPEM, replacement.PrivateKeyPEM) {
		t.Fatal("renewal reused material", err)
	}
	replacement.State, replacement.AvailableAt = "failed", renew.Add(time.Hour)
	if _, err := current.Save(ctx, replacement, renew); err != nil {
		t.Fatal(err)
	}
	cert, key, err := current.Installed(ctx)
	if err != nil || !bytes.Equal(cert, pem) || !bytes.Equal(key, work.PrivateKeyPEM) {
		t.Fatal("lost installed pair during failed renewal", err)
	}
}
