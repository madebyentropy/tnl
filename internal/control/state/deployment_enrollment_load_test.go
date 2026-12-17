package state

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// both control processes enforce one project limit. measure registration
// and mass revocation separately; cleanup is not startup latency.
func TestLoadSharedDeploymentEnrollment(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierDatabaseLoad)
	if *loadPublicURLs < 2 || int64(*loadPublicURLs) > 2147483647 || *loadDelay < 0 || *loadDelay > 50*time.Millisecond {
		t.Fatal("invalid registration workload size or delay")
	}
	env := newDeploymentPublicationFixture(t)
	d, now, r := env.d, env.now, env.project
	team, err := d.GetTeam(t.Context(), r.ActorID, r.TeamID)
	if err != nil {
		t.Fatal(err)
	}
	f := &controlLoadFixture{database: d, now: now, routes: *loadPublicURLs, delay: *loadDelay}
	f.openControls(t)
	for _, control := range f.controls {
		control.ConfigureProjectPublisherLimits(map[string]int{r.TeamID + "/" + r.ProjectKey: f.routes})
	}
	proofs := make([]VerifiedPublisher, f.routes+1)
	for index := range proofs {
		proofs[index], _ = testPublisherProof(t, env.host.installation, env.host.integration.ID, fmt.Sprintf("app-%d", index), now)
		proofs[index].App = &controlv1.IntegrationAppSelection{Team: team.DisplayName, Project: r.ProjectKey, Environment: r.Deployment}
	}
	members := make([]IntegrationPublisher, f.routes)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	f.startMetrics(t)
	started := time.Now()
	var next atomic.Int64
	var workers sync.WaitGroup
	start := make(chan struct{})
	failures := make(chan error, 32)
	for worker := range 32 {
		workers.Go(func() {
			<-start
			for {
				index := int(next.Add(1) - 1)
				if index >= len(members) {
					return
				}
				call, stop := context.WithTimeout(ctx, 20*time.Second)
				member, err := f.controls[worker%2].RegisterIntegrationPublisher(call, proofs[index], now)
				stop()
				if err != nil {
					failures <- err
					return
				}
				members[index] = member
			}
		})
	}
	close(start)
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	t.Logf("phase=register publishers=%d workers=32 elapsed=%s", len(members), time.Since(started))
	f.logStats(t)
	for _, member := range members {
		if member.ID == "" || len(member.Assignments) != 1 || member.Assignments[0].EnvironmentID != env.production.ID {
			t.Fatal("registration omitted its selected environment")
		}
	}
	// a lost reply can be retried at capacity without consuming another place.
	replayed, err := f.controls[1].RegisterIntegrationPublisher(ctx, proofs[0], now)
	first := members[0]
	if err != nil || replayed.ID != first.ID || replayed.KeyID != first.KeyID || replayed.DisplayID != first.DisplayID ||
		!replayed.ExpiresAt.Equal(first.ExpiresAt) || !slices.Equal(replayed.Assignments, first.Assignments) {
		t.Fatal("full-budget replay changed the publisher", err)
	}
	if _, err := f.controls[0].RegisterIntegrationPublisher(ctx, proofs[len(members)], now); !errors.Is(err, ErrProjectPublisherLimit) {
		t.Fatal("registration exceeded the project limit", err)
	}
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.integration_publishers WHERE integration_id=$1`,
		env.host.integration.ID).Scan(&count); err != nil || count != len(members) {
		t.Fatal("durable publisher count changed", count, err)
	}
	for index, member := range members {
		var matches bool
		if err := d.pool.QueryRow(ctx, `SELECT p.integration_id=$2 AND p.app_assignment_id=$3 AND k.public_key=$4 AND s.grant_id=$5
			FROM control.integration_publishers p JOIN control.publisher_identity_keys k ON k.id=p.key_id
			JOIN control.integration_publisher_scopes s ON s.publisher_identity_id=p.publisher_identity_id AND s.assignment_id=p.app_assignment_id
			WHERE p.publisher_identity_id=$1`,
			member.ID, env.host.integration.ID, member.Assignments[0].ID, []byte(proofs[index].PublicKey), member.Assignments[0].GrantID).Scan(&matches); err != nil || !matches {
			t.Fatal("registration changed an exact key or binding", index, err)
		}
	}
	f.startMetrics(t)
	started = time.Now()
	next.Store(0)
	failures = make(chan error, 16)
	for worker := range 16 {
		workers.Go(func() {
			for {
				index := int(next.Add(1) - 1)
				if index >= len(members) {
					return
				}
				call, stop := context.WithTimeout(ctx, 20*time.Second)
				err := f.controls[worker%2].RevokePublisherIdentity(call, r.TeamID, members[index].ID, r.ActorID, now)
				stop()
				if err != nil {
					failures <- err
					return
				}
			}
		})
	}
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	t.Logf("phase=revoke publishers=%d workers=16 elapsed=%s", len(members), time.Since(started))
	f.logStats(t)
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.integration_publishers member
		JOIN control.publisher_identities publisher ON publisher.id=member.publisher_identity_id
		WHERE member.integration_id=$1 AND publisher.revoked_at IS NOT NULL`, env.host.integration.ID).Scan(&count); err != nil || count != len(members) {
		t.Fatal("revocation did not fence every registered process", count, err)
	}
	if _, err := f.controls[0].RegisterIntegrationPublisher(ctx, proofs[len(members)], now); err != nil {
		t.Fatal("revocation did not free project capacity", err)
	}
}
