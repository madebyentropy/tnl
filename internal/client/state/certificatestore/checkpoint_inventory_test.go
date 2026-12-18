package certificatestore

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestCertificateCheckpointInventoryBeyond1024Plans(t *testing.T) {
	storage := newHostStorage()
	scope := Scope{ControlURL: "https://control.example", TeamID: "team", PublisherIdentityID: "pub_0123456789abcdefghijkl"}
	const boundary = 1024
	plans := make([]controlv1.CertificatePlan, boundary+1)
	var first Pending
	for i := range plans {
		name := fmt.Sprintf("app-%d.example", i)
		plans[i] = controlv1.CertificatePlan{CacheKey: name, Scope: name, Identifiers: []string{name}, ChallengeMethod: controlv1.Dns01}
		// generate real keys and CSRs independently. assemble their history
		// once so only the append across 1024 scans the full inventory.
		const checkpoint = "certificate-plans-v1.json"
		if i == boundary {
			data, err := json.Marshal(certificateCheckpoints{Version: 1, Server: scope.ControlURL, Team: scope.TeamID, Publisher: scope.PublisherIdentityID, Plans: plans[:i]})
			if err != nil {
				t.Fatal(err)
			}
			storage.records[checkpoint] = data
		} else {
			delete(storage.records, checkpoint)
		}
		cache, err := New(storage, scope, plans[i])
		if err != nil {
			t.Fatal(err)
		}
		pending, err := cache.Pending(t.Context(), name)
		if err != nil {
			t.Fatalf("plan %d: %v", i, err)
		}
		if i == 0 {
			first = pending
		}
	}
	cache, err := New(storage, scope, plans[0])
	if err != nil {
		t.Fatal(err)
	}
	checkpoints, _, err := cache.checkpoints(t.Context())
	if err != nil || len(checkpoints) != len(plans) {
		t.Fatal("checkpoint inventory was truncated", len(checkpoints), err)
	}
	recovered, err := cache.Pending(t.Context(), plans[0].CacheKey)
	if err != nil || !bytes.Equal(first.CSRDER, recovered.CSRDER) {
		t.Fatal("growing history replaced an older key", err)
	}
	if err := RequirePlans(t.Context(), storage, scope, plans); err != nil {
		t.Fatal(err)
	}
	entries := make([]string, 0, len(storage.records))
	for name := range storage.records {
		entries = append(entries, name)
	}
	if found, err := MaterialExists(t.Context(), storage, scope, entries); err != nil || !found {
		t.Fatal("complete inventory did not recover", err)
	}
	delete(storage.records, certificateFilename(cache.planJSON))
	if err := RequirePlans(t.Context(), storage, scope, plans); err == nil {
		t.Fatal("missing old key escaped the full control inventory")
	}
	if _, err := MaterialExists(t.Context(), storage, scope, entries); err == nil {
		t.Fatal("partial restoration escaped the durable checkpoint")
	}
}

type appendAfterCheckpointRead struct {
	Storage
	appendPlan func()
}

func (s *appendAfterCheckpointRead) Read(ctx context.Context, name string, limit int64) ([]byte, bool, error) {
	data, found, err := s.Storage.Read(ctx, name, limit)
	if name == "certificate-plans-v1.json" && s.appendPlan != nil {
		s.appendPlan()
		s.appendPlan = nil
	}
	return data, found, err
}

func TestCertificateInventoryRejectsAppendDuringRestore(t *testing.T) {
	storage := newHostStorage()
	first := hostCache(t, storage)
	if _, err := first.Pending(t.Context(), first.plan.CacheKey); err != nil {
		t.Fatal(err)
	}
	scope := Scope{ControlURL: first.server, TeamID: first.teamID, PublisherIdentityID: first.publisherIdentityID}
	next, err := New(storage, scope, controlv1.CertificatePlan{
		CacheKey: "next.example", Scope: "next.example", Identifiers: []string{"next.example"}, ChallengeMethod: controlv1.Dns01,
	})
	if err != nil {
		t.Fatal(err)
	}
	files := &appendAfterCheckpointRead{Storage: storage, appendPlan: func() {
		if _, err := next.Pending(t.Context(), next.plan.CacheKey); err != nil {
			t.Fatal(err)
		}
	}}
	entries := []string{certificateFilename(first.planJSON)}
	if found, err := MaterialExists(t.Context(), files, scope, entries); found || !errors.Is(err, ErrPublisherStateConflict) {
		t.Fatal("a stale listing hid the newly checkpointed plan", found, err)
	}
	entries = append(entries, certificateFilename(next.planJSON))
	if found, err := MaterialExists(t.Context(), files, scope, entries); !found || err != nil {
		t.Fatal("fresh listing did not include the new plan", found, err)
	}
}
