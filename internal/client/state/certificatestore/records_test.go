package certificatestore

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSharedCertificateRecoveryAndStaleWriters(t *testing.T) {
	ctx := t.Context()
	records := FileRecords{Files: newHostStorage()}
	plan := hostCache(t, records.Files).plan
	const assignment = "ia_0123456789abcdefghijkl"
	open := func(id string) *CertificateCache {
		cache, err := NewShared(records, "https://control.example", "tm_0123456789abcdefghijkl", id, plan)
		if err != nil {
			t.Fatal(err)
		}
		return cache
	}
	const host = "route.example"
	a, b := open(assignment), open(assignment)
	var wg sync.WaitGroup
	pending := make([]Pending, 2)
	for i, c := range []*CertificateCache{a, b} {
		wg.Go(func() {
			var err error
			pending[i], err = c.Pending(ctx, host)
			if errors.Is(err, ErrRecordChanged) {
				pending[i], err = c.Pending(ctx, host)
			}
			if err != nil {
				t.Errorf("prepare: %v", err)
			}
		})
	}
	wg.Wait()
	if t.Failed() || !bytes.Equal(pending[0].CSRDER, pending[1].CSRDER) {
		t.Fatal("publishers did not converge on one pending order")
	}
	next, err := b.NewPending(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.NewPending(ctx, host); !errors.Is(err, ErrRecordChanged) {
		t.Fatalf("stale replacement: %v", err)
	}
	const issuance = "iss_0123456789abcdefghijkl"
	if _, err = b.Stage(ctx, host, next, hostCertificate(t, next), time.Now().Add(time.Hour), issuance); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Stage(ctx, host, next, hostCertificate(t, next), time.Now().Add(time.Hour), "another-order"); !errors.Is(err, ErrRecordChanged) {
		t.Fatalf("overwrote staged issuance for same CSR: %v", err)
	}
	restarted := open(assignment)
	staged, ok, err := restarted.Staged(ctx, host)
	if err != nil || !ok || staged.IssuanceID != issuance {
		t.Fatalf("staged after restart: %v, %v", ok, err)
	}
	if err = restarted.Promote(ctx, host, issuance); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Pending(ctx, host); !errors.Is(err, ErrRecordChanged) {
		t.Fatalf("opened another order after concurrent promotion: %v", err)
	}
	if _, err = a.Stage(ctx, host, pending[0], hostCertificate(t, pending[0]), time.Now().Add(time.Hour), issuance); !errors.Is(err, ErrRecordChanged) {
		t.Fatalf("stale stage: %v", err)
	}
	current, ok, err := open(assignment).Current(ctx, host)
	if err != nil || !ok || !current.Certificate.Leaf.Equal(staged.Certificate.Leaf) {
		t.Fatalf("current after replacement: %v, %v", ok, err)
	}
	if _, ok, err = open("ia_0123456789abcdefghijkm").Current(ctx, host); ok || err != nil {
		t.Fatalf("new assignment inherited certificate: %v, %v", ok, err)
	}
}
