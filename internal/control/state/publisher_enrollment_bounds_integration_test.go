package state

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationPublisherEnrollmentUsesExplicitAllowances(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	ctx, d, now, r := t.Context(), f.d, f.now, f.project
	team, err := d.GetTeam(ctx, r.ActorID, r.TeamID)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(index int, environment string) VerifiedPublisher {
		t.Helper()
		p, _ := testPublisherProof(t, f.host.installation, f.host.integration.ID, fmt.Sprintf("process-%d", index), now)
		p.App = &controlv1.IntegrationAppSelection{Team: team.DisplayName, Project: r.ProjectKey, Environment: environment}
		return p
	}
	first := proof(0, "production")
	late := first
	late.ExpiresAt = late.ExpiresAt.Add(time.Microsecond)
	if _, err := d.RegisterIntegrationPublisher(ctx, late, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("accepted a publisher lease beyond two minutes", err)
	}
	registered, err := d.RegisterIntegrationPublisher(ctx, first, now)
	if err != nil || !registered.ExpiresAt.Equal(first.ExpiresAt.Truncate(time.Microsecond)) {
		t.Fatal("registration changed the signed deadline", err)
	}
	want := []string{registered.DisplayID}
	for index := 1; index < 255; index++ {
		p, err := d.RegisterIntegrationPublisher(ctx, proof(index, "production"), now)
		if err != nil {
			t.Fatal("unexpected publisher limit", index, err)
		}
		want = append(want, p.DisplayID)
	}
	// cross the former implicit limit concurrently in two environments.
	start := make(chan struct{})
	var workers sync.WaitGroup
	results := make(chan IntegrationPublisher, 2)
	for i, name := range []string{"production", "staging"} {
		p := proof(255+i, name)
		workers.Go(func() {
			<-start
			member, err := d.RegisterIntegrationPublisher(ctx, p, now)
			if err != nil || len(member.Assignments) != 1 || member.Assignments[0].Name != name {
				t.Errorf("concurrent registration in %s failed: %v", name, err)
				return
			}
			results <- member
		})
	}
	close(start)
	workers.Wait()
	close(results)
	for p := range results {
		want = append(want, p.DisplayID)
	}
	slices.Sort(want)
	checkInventory := func() {
		t.Helper()
		var got []string
		for cursor := ""; ; {
			page, err := d.ListIntegrationPublishers(ctx, r.TeamID, r.ActorID, f.host.integration.ID, cursor, now)
			if err != nil || len(page.Publishers) > 100 || len(got)+len(page.Publishers) > len(want) {
				t.Fatal("invalid publisher page", err)
			}
			for _, p := range page.Publishers {
				if p.State != controlv1.IntegrationPublisherIdle || p.Connections != 0 || p.Services != 0 {
					t.Fatal("inventory reported a run for an idle app")
				}
				got = append(got, p.Publisher)
			}
			if page.NextCursor == nil {
				break
			}
			if len(page.Publishers) != 100 || *page.NextCursor == cursor {
				t.Fatal("publisher inventory failed to advance")
			}
			cursor = *page.NextCursor
		}
		if !slices.Equal(got, want) {
			t.Fatal("inventory repeated, reordered or omitted a live publisher")
		}
	}
	checkInventory()
	setLimit := func(limit int) {
		d.ConfigureProjectPublisherLimits(map[string]int{r.TeamID + "/" + r.ProjectKey: limit})
	}
	setLimit(257)
	next := proof(257, "staging")
	if _, err := d.RegisterIntegrationPublisher(ctx, next, now); !errors.Is(err, ErrProjectPublisherLimit) {
		t.Fatal("ignored the explicit project limit", err)
	}
	if again, err := d.RegisterIntegrationPublisher(ctx, first, now); err != nil || again.ID != registered.ID ||
		again.KeyID != registered.KeyID || !slices.Equal(again.Assignments, registered.Assignments) {
		t.Fatal("retry at the limit changed publisher identity or grants", err)
	}
	for range 2 {
		if err := d.RevokePublisherIdentity(ctx, r.TeamID, registered.ID, r.ActorID, now); err != nil {
			t.Fatal("publisher revocation was not repeatable", err)
		}
	}
	want = slices.DeleteFunc(want, func(id string) bool { return id == registered.DisplayID })
	checkInventory()
	if _, err := d.RegisterIntegrationPublisher(ctx, first, now); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("replay revived revoked authority", err)
	}
	if _, err := d.RegisterIntegrationPublisher(ctx, next, now); err != nil {
		t.Fatal("revocation did not free capacity for another environment", err)
	}
	setLimit(258)
	if _, err := d.RegisterIntegrationPublisher(ctx, proof(258, "production"), now); err != nil {
		t.Fatal("raising the limit did not admit another publisher", err)
	}
}
