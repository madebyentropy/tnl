package state

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestIntegrationCertificatePendingCAOrderReuseAfterCancellation(t *testing.T) {
	f := newServicePublicationFixture(t)
	d, now := f.database, f.now
	first := createPlanIssuanceWork(t, d, now, f.run, f.prepared.CertificatePlan, false, reusedPendingCAOrder)
	if err := d.CloseServiceRun(t.Context(), f.service.ID, f.run.RunID, f.run.Token, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	cleanup, found, err := d.ClaimACMEOrderWork(t.Context(), "reuse-cleanup", now, time.Minute)
	if err != nil || !found || cleanup.ID != first.ID || cleanup.State != "canceled" || cleanup.Authorizations[0].State != "cleaning" {
		t.Fatalf("canceled cleanup claim: found=%t state=%s error=%v", found, cleanup.State, err)
	}
	cleanup.Authorizations[0].State = "complete"
	cleanup.Authorizations[0].CleanupCompletedAt = &now
	cleanup.Authorizations[0].AvailableAt, cleanup.AvailableAt = now, now
	cleanup, err = d.SaveACMEOrderWork(t.Context(), cleanup, now)
	if err != nil || cleanup.Authorizations[0].ValidatedAt != nil {
		t.Fatal("cancellation did not retain an unvalidated, cleaned challenge", err)
	}
	previous := retainedCertificateReuseSnapshot(t, d, first.ID)
	now = now.Add(time.Second)
	f.start(t, "after-cancellation", now)
	second := createPlanIssuanceWork(t, d, now, f.run, f.prepared.CertificatePlan, false, reusedPendingCAOrder)
	assertIndependentReusedAuthorizations(t, first, second)
	if retainedCertificateReuseSnapshot(t, d, first.ID) != previous {
		t.Fatal("CA reuse changed retained canceled order, CSR, account key, or authorization history")
	}
	loaded, err := d.GetServiceCertificateIssuance(t.Context(), f.service.ID, f.run.RunID, f.run.Token, second.ID, now)
	if err != nil || loaded.State != "authorizing" {
		t.Fatal("replacement local run could not resume the reused pending CA order", err)
	}
}

func TestIntegrationCertificatePendingAuthorizationOverlapKeepsIndependentFences(t *testing.T) {
	f := newServicePublicationFixture(t)
	d, now := f.database, f.now
	first := createPlanIssuanceWork(t, d, now, f.run, f.prepared.CertificatePlan, false, func(work *ACMEOrderWork) {
		reusedPendingCAOrder(work)
		work.AvailableAt = now.Add(time.Second)
	})
	second := createPlanIssuanceWork(t, d, now, f.run, f.prepared.CertificatePlan, false, func(work *ACMEOrderWork) {
		reusedPendingCAOrder(work)
		work.AvailableAt = now.Add(2 * time.Second)
	})
	assertIndependentReusedAuthorizations(t, first, second)
	old, found, err := d.ClaimACMEOrderWork(t.Context(), "old-owner", now.Add(time.Second), time.Minute)
	if err != nil || !found || old.ID != first.ID {
		t.Fatal("first overlapping order claim", found, err)
	}
	other, found, err := d.ClaimACMEOrderWork(t.Context(), "other-owner", now.Add(2*time.Second), time.Minute)
	if err != nil || !found || other.ID != second.ID {
		t.Fatal("independent overlapping order did not progress", found, err)
	}
	crossed := old
	crossed.Authorizations = slices.Clone(other.Authorizations)
	if _, err := d.SaveACMEOrderWork(t.Context(), crossed, now.Add(2*time.Second)); !errors.Is(err, ErrACMEWorkStale) {
		t.Fatal("matching remote URLs allowed one local order to adopt another's presentation", err)
	}
	other.Authorizations[0].State, other.AvailableAt = "presented", now.Add(time.Hour)
	if _, err := d.SaveACMEOrderWork(t.Context(), other, now.Add(2*time.Second)); err != nil {
		t.Fatal("second order could not advance independently", err)
	}
	at := now.Add(time.Minute + time.Second)
	takeover, found, err := d.ClaimACMEOrderWork(t.Context(), "replacement-owner", at, time.Minute)
	if err != nil || !found || takeover.ID != first.ID || takeover.WorkEpoch <= old.WorkEpoch {
		t.Fatal("first order takeover lost its own epoch", found, err)
	}
	if _, err := d.SaveACMEOrderWork(t.Context(), old, at); !errors.Is(err, ErrACMEWorkStale) {
		t.Fatal("stale first-order worker survived takeover", err)
	}
	takeover.Authorizations[0].State = "cleaning"
	takeover.State, takeover.AvailableAt = "canceled", now.Add(time.Hour)
	if _, err := d.SaveACMEOrderWork(t.Context(), takeover, at); err != nil {
		t.Fatal("first order could not enter independent cleanup", err)
	}
	challenge, err := d.GetDNSChallengeContextForSubject(t.Context(), second.Subject, second.Authorizations[0].ID)
	if err != nil || len(challenge.Presentations) != 2 {
		t.Fatal("reused authorization lost its shared DNS presentations", err)
	}
	active := 0
	for _, presentation := range challenge.Presentations {
		if presentation.ChallengeDigest != first.Authorizations[0].ChallengeDigest {
			t.Fatal("shared challenge digest changed")
		}
		if presentation.Active {
			active++
		}
	}
	if active != 1 {
		t.Fatal("one order's cleanup revoked another's shared challenge", active)
	}
}

func reusedPendingCAOrder(work *ACMEOrderWork) {
	work.OrderURL = "https://acme.example.test/order/shared-pending"
	work.FinalizeURL = "https://acme.example.test/finalize/shared-pending"
	authorization := &work.Authorizations[0]
	authorization.AuthorizationURL = "https://acme.example.test/authz/shared-pending"
	authorization.ChallengeURL = "https://acme.example.test/challenge/shared-pending"
	authorization.ChallengeToken = "shared-pending-token"
	authorization.ChallengeDigest = sha256.Sum256([]byte("shared-pending-token.thumbprint"))
}

func assertIndependentReusedAuthorizations(t *testing.T, first, second ACMEOrderWork) {
	t.Helper()
	a, b := first.Authorizations[0], second.Authorizations[0]
	if first.ID == second.ID || first.OrderURL != second.OrderURL || first.Account.ID != second.Account.ID ||
		!slices.Equal(first.CertificateIdentifiers, second.CertificateIdentifiers) ||
		a.ID == b.ID || a.PresentationReference == b.PresentationReference ||
		a.AuthorizationURL != b.AuthorizationURL || a.ChallengeURL != b.ChallengeURL ||
		a.ChallengeToken != b.ChallengeToken || a.ChallengeDigest != b.ChallengeDigest {
		t.Fatal("CA reuse did not preserve independent local identities and identical remote identities")
	}
}

func retainedCertificateReuseSnapshot(t *testing.T, d *Database, orderID string) string {
	t.Helper()
	var snapshot string
	if err := d.pool.QueryRow(t.Context(), `SELECT jsonb_build_array(
		to_jsonb(issuance),to_jsonb(account)-'updated_at',
		(SELECT jsonb_agg(to_jsonb(auth) ORDER BY auth.id) FROM control.acme_authorizations auth WHERE auth.order_id=issuance.id))::text
		FROM control.acme_orders issuance JOIN control.acme_accounts account ON account.id=issuance.account_id WHERE issuance.id=$1`, orderID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
