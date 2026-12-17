package certificatestore

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/certificatetest"
)

func TestSharedSuppliedCertificateDoesNotReplaceWildcardOrSibling(t *testing.T) {
	ctx := t.Context()
	records := FileRecords{Files: newHostStorage()}
	plan := hostCache(t, records.Files).plan
	plan.Identifiers = []string{"*.apps.example"}
	const assignment = "ia_0123456789abcdefghijkl"
	const host = "web.apps.example"
	open := func(id string) *CertificateCache {
		t.Helper()
		cache, err := NewShared(records, "https://control.example", "tm_0123456789abcdefghijkl", id, plan)
		if err != nil {
			t.Fatal(err)
		}
		return cache
	}
	a, b := open(assignment), open(assignment)
	pending, err := a.Pending(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuer := certificatetest.New(t, now)
	stage := func(cache *CertificateCache, until time.Time) Material {
		t.Helper()
		leaf := issuer.Issue(t, []string{host}, now, until, nil)
		material, err := cache.StageSupplied(ctx, host, leaf.Chain, leaf.Key)
		if err != nil {
			t.Fatal(err)
		}
		return material
	}
	first := stage(a, now.Add(time.Hour))
	next := stage(b, now.Add(2*time.Hour))
	if err := a.PromoteSupplied(ctx, host, first.Fingerprint); !errors.Is(err, ErrRecordChanged) {
		t.Fatal("stale acknowledgement displaced a newer candidate", err)
	}
	for _, cache := range []*CertificateCache{b, open(assignment)} {
		if err := cache.PromoteSupplied(ctx, host, next.Fingerprint); err != nil {
			t.Fatal("promotion did not survive retry", err)
		}
	}
	if current, ok, err := a.CurrentSupplied(ctx, host); err != nil || !ok || current.Fingerprint != next.Fingerprint {
		t.Fatal("lost acknowledged material", err)
	}
	if _, ok, err := a.CurrentSupplied(ctx, "other.apps.example"); err != nil || ok {
		t.Fatal("sibling inherited another app's supplied certificate", err)
	}
	if _, ok, err := open("ia_0123456789abcdefghijkm").CurrentSupplied(ctx, host); err != nil || ok {
		t.Fatal("replacement assignment inherited supplied material", err)
	}
	if restored, err := b.Pending(ctx, "other.apps.example"); err != nil || !bytes.Equal(restored.CSRDER, pending.CSRDER) {
		t.Fatal("supplied material replaced the pending wildcard", err)
	}
}

func TestSuppliedCertificateDurableTransitions(t *testing.T) {
	files := newHostStorage()
	cache := hostCache(t, files)
	now := time.Now()
	issuer := certificatetest.New(t, now)
	first := issuer.Issue(t, []string{"route.example"}, now, now.Add(time.Hour), nil)
	staged, err := cache.StageSupplied(t.Context(), "route.example", first.Chain, first.Key)
	if err != nil || staged.Fingerprint == "" || staged.IssuanceID != "" {
		t.Fatal("supplied staging failed or invented an issuance", err)
	}
	if _, found, err := cache.CurrentSupplied(t.Context(), "route.example"); err != nil || found {
		t.Fatal("staging exposed unacknowledged material", found, err)
	}
	if err := cache.PromoteSupplied(t.Context(), "route.example", "wrong"); err == nil {
		t.Fatal("another fingerprint was promoted")
	}
	if err := cache.PromoteSupplied(t.Context(), "route.example", staged.Fingerprint); err != nil {
		t.Fatal(err)
	}
	restored := hostCache(t, files)
	current, found, err := restored.CurrentSupplied(t.Context(), "route.example")
	if err != nil || !found || current.Fingerprint != staged.Fingerprint ||
		!bytes.Equal(current.Certificate.Certificate[0], first.Certificate.Certificate[0]) {
		t.Fatal("restore lost exact supplied key or leaf", err)
	}
	if _, _, err := restored.Current(t.Context(), "route.example"); err == nil {
		t.Fatal("managed path adopted supplied material as an issuance")
	}
	second := issuer.Issue(t, []string{"route.example"}, now, now.Add(2*time.Hour), nil)
	replacement, err := cache.StageSupplied(t.Context(), "route.example", second.Chain, second.Key)
	if err != nil {
		t.Fatal(err)
	}
	current, found, err = restored.CurrentSupplied(t.Context(), "route.example")
	if err != nil || !found || current.Fingerprint != staged.Fingerprint {
		t.Fatal("unacknowledged replacement displaced the current key", err)
	}
	if err := restored.PromoteSupplied(t.Context(), "route.example", replacement.Fingerprint); err != nil {
		t.Fatal(err)
	}
	current, found, err = cache.CurrentSupplied(t.Context(), "route.example")
	if err != nil || !found || current.Fingerprint != replacement.Fingerprint {
		t.Fatal("replacement did not become current", err)
	}
	if _, err := cache.StageSupplied(t.Context(), "other.example", first.Chain, first.Key); err == nil {
		t.Fatal("storage accepted a hostname outside the plan")
	}
}
