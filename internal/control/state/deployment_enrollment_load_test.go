package state

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
)

// one enrollment on two control processes retains its exact budget. log
// redemption and mass revocation separately; cleanup is not startup latency.
func TestLoadSharedDeploymentEnrollment(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierDatabaseLoad)
	if *loadPublicURLs < 2 || int64(*loadPublicURLs) > 2147483647 || *loadDelay < 0 || *loadDelay > 50*time.Millisecond {
		t.Fatal("invalid enrollment workload size or delay")
	}
	d, now, _, _ := newPublishRunPrerequisites(t)
	_, request := deploymentPublisherRequest(t, d, now)
	request.MaxMembers = *loadPublicURLs
	enrollment, err := d.CreateDeploymentPublisherEnrollment(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	f := &controlLoadFixture{database: d, now: now, routes: *loadPublicURLs, delay: *loadDelay}
	f.openControls(t)
	keys := make([]publisherproof.PublicKey, f.routes+1)
	for index := range keys {
		public, _, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[index] = public
	}
	members := make([]DeploymentPublisherIdentity, f.routes)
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
				member, err := f.controls[worker%2].RedeemDeploymentPublisherEnrollment(call, enrollment.Key, keys[index], now)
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
	t.Logf("phase=enroll publishers=%d workers=32 elapsed=%s", len(members), time.Since(started))
	f.logStats(t)
	for _, member := range members {
		if member.PublisherIdentityID == "" || member.DeploymentID != enrollment.DeploymentID {
			t.Fatal("enrollment omitted an exact member")
		}
	}
	// retry an enrolled key at a full budget, then reject a fresh key. a lost
	// reply must not consume another slot or bypass max_members.
	replayed, err := f.controls[1].RedeemDeploymentPublisherEnrollment(ctx, enrollment.Key, keys[0], now)
	if err != nil || replayed != members[0] {
		t.Fatal("full-budget replay changed the enrolled member", err)
	}
	if _, err := f.controls[0].RedeemDeploymentPublisherEnrollment(ctx, enrollment.Key, keys[len(members)], now); !errors.Is(err, ErrDeploymentPublisher) {
		t.Fatal("enrollment exceeded max_members", err)
	}
	var count int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_members WHERE enrollment_id=$1`,
		enrollment.ID).Scan(&count); err != nil || count != len(members) {
		t.Fatal("durable enrollment budget changed", count, err)
	}
	for index, member := range members {
		var matches bool
		if err := d.pool.QueryRow(ctx, `SELECT enrollment_id=$2 AND deployment_id=$3 AND public_key=$4
			FROM control.deployment_publisher_members WHERE publisher_identity_id=$1`,
			member.PublisherIdentityID, enrollment.ID, enrollment.DeploymentID, []byte(keys[index])).Scan(&matches); err != nil || !matches {
			t.Fatal("enrollment changed an exact key or binding", index, err)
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
				err := f.controls[worker%2].RevokeDeploymentPublisher(call, request.DeploymentScope,
					enrollment.DeploymentID, members[index].PublisherIdentityID, now)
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
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_members member
		JOIN control.publisher_identities publisher ON publisher.id=member.publisher_identity_id
		WHERE member.enrollment_id=$1 AND publisher.revoked_at IS NOT NULL`, enrollment.ID).Scan(&count); err != nil || count != len(members) {
		t.Fatal("revocation did not fence every enrolled member", count, err)
	}
}
