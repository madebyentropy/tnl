package ecstask

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func TestRolloutRequiresHealthyNewerPrimary(t *testing.T) {
	const arn = "arn:aws:ecs:us-west-2:123456789012:service/live/live"
	now := time.Now()
	service := func(id string, when time.Time, state types.DeploymentRolloutState, count int32) types.Service {
		return types.Service{ServiceArn: new(arn), Status: new("ACTIVE"), DesiredCount: 2, Deployments: []types.Deployment{{
			Id: new("ecs-svc/" + id), Status: new("PRIMARY"), CreatedAt: &when, RolloutState: state, DesiredCount: 2, RunningCount: count,
		}}}
	}
	r := rollout{task: Task{deployment: "ecs-svc/2", serviceARN: arn}}
	var successful string
	replaced := func(s types.Service) bool {
		return r.replaced(s, func(revision string) bool { return revision == successful })
	}
	newer := now.Add(time.Minute)
	good := service("3", newer, types.DeploymentRolloutStateCompleted, 2)
	for _, s := range []types.Service{
		good,
		service("2", now, types.DeploymentRolloutStateInProgress, 2),
		service("1", now.Add(-time.Minute), types.DeploymentRolloutStateCompleted, 2),
		service("3", newer, types.DeploymentRolloutStateFailed, 2),
		service("3", newer, types.DeploymentRolloutStateInProgress, 2),
		service("3", newer, types.DeploymentRolloutStateCompleted, 1),
	} {
		for range 2 {
			if replaced(s) {
				t.Fatal("retired without a healthy replacement")
			}
		}
	}
	if replaced(good) || replaced(types.Service{}) || replaced(good) || !replaced(good) {
		t.Fatal("expected two consecutive observations of the replacement")
	}
	pending := service("4", newer, types.DeploymentRolloutStateInProgress, 2)
	successful = "arn:aws:ecs:us-west-2:123456789012:service-revision/live/live/3"
	for range 2 {
		if replaced(pending) {
			t.Fatal("success on a previous revision retired the source")
		}
	}
	successful = "arn:aws:ecs:us-west-2:123456789012:service-revision/live/live/4"
	if replaced(service("4", newer, types.DeploymentRolloutStateInProgress, 1)) || replaced(pending) || !replaced(pending) {
		t.Fatal("expected two observations of early success at full capacity")
	}
}

func TestRolloutFencesAdmissionBeforeClearingProtection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		changes := make(chan bool, 4)
		p := newProtection(func(_ context.Context, protect bool) (time.Time, error) {
			changes <- protect
			return time.Now().Add(protectionDuration), nil
		})
		done := make(chan error, 1)
		go func() { done <- p.Run(ctx) }()
		release, err := p.Acquire(ctx)
		if err != nil || !<-changes {
			t.Fatal("admission not protected", err)
		}
		p.Retire(15 * time.Minute)
		p.Retire(time.Hour)
		if until := <-p.Withdrawal(); time.Until(until) != 15*time.Minute {
			t.Fatal("retirement deadline changed")
		}
		if _, err := p.Acquire(ctx); !errors.Is(err, ErrProtection) {
			t.Fatal("retiring task accepted another visitor")
		}
		synctest.Wait()
		if len(changes) != 0 || len(p.Withdrawal()) != 0 {
			t.Fatal("duplicate retirement or early unprotect")
		}
		release()
		if <-changes {
			t.Fatal("did not clear protection")
		}
		synctest.Wait()
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
