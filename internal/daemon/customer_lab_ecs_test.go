package daemon

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/jackc/pgx/v5"
)

func checkLabProtection(t *testing.T, client *ecs.Client, name string, tasks ...string) {
	t.Helper()
	out, err := client.GetTaskProtection(t.Context(), &ecs.GetTaskProtectionInput{Cluster: &name, Tasks: tasks})
	if err != nil || len(out.Failures) != 0 || len(out.ProtectedTasks) != len(tasks) {
		t.Fatal("read task protection", err)
	}
	for _, task := range tasks {
		var protected bool
		for _, p := range out.ProtectedTasks {
			if aws.ToString(p.TaskArn) == task && p.ProtectionEnabled && aws.ToTime(p.ExpirationDate).After(time.Now()) {
				protected = true
			}
		}
		if !protected {
			t.Fatal("live PostgreSQL backend has no scale-in protection", task)
		}
	}
}

// observe rollout success while the original transaction still holds the
// source task. a completed cleanup alone cannot prove deferred cleanup.
func checkLabDrain(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, run string) string {
	t.Helper()
	client := ecs.NewFromConfig(cfg)
	var task string
	var expires time.Time
	err := f.inspect.QueryRowContext(t.Context(), `SELECT p.compute_id,p.lease_expires_at
		FROM control.service_runs r JOIN control.integration_publishers p USING(publisher_identity_id)
		JOIN control.service_run_withdrawals w ON w.service_run_id=r.id
		WHERE r.id=$1 AND r.closed_at IS NULL`, run).Scan(&task, &expires)
	if err != nil {
		t.Fatal("read draining task", err)
	}
	checkLabProtection(t, client, name, task)
	old, err := client.DescribeTasks(t.Context(), &ecs.DescribeTasksInput{Cluster: &name, Tasks: []string{task}})
	if err != nil || len(old.Tasks) != 1 || aws.ToString(old.Tasks[0].LastStatus) != "RUNNING" {
		t.Fatal("missing protected source task", err)
	}
	revision := strings.TrimPrefix(aws.ToString(old.Tasks[0].StartedBy), "ecs-svc/")
	out, err := client.ListServiceDeployments(t.Context(), &ecs.ListServiceDeploymentsInput{Cluster: &name, Service: &name, MaxResults: aws.Int32(1)})
	if err != nil || len(out.ServiceDeployments) != 1 || out.ServiceDeployments[0].Status != types.ServiceDeploymentStatusSuccessful ||
		revision == "" || strings.HasSuffix(aws.ToString(out.ServiceDeployments[0].TargetServiceRevisionArn), "/"+revision) {
		t.Fatal("replacement deployment has not succeeded", err)
	}
	t.Log("ECS reported deployment success while the source task was running and protected")
	labWait(t, 3*time.Minute, "protected transaction across the original lease deadline", func(ctx context.Context) (bool, error) {
		var renewed bool
		err := f.inspect.QueryRowContext(ctx, `SELECT clock_timestamp()>$2 AND p.lease_expires_at>clock_timestamp()
			FROM control.service_runs r JOIN control.integration_publishers p USING(publisher_identity_id)
			WHERE r.id=$1 AND r.closed_at IS NULL AND p.compute_id=$3`, run, expires, task).Scan(&renewed)
		return renewed, err
	})
	checkLabProtection(t, client, name, task)
	t.Log("original task renewed its lease while draining")
	return task
}

func waitLabTaskStopped(t *testing.T, cfg aws.Config, name, task string) {
	t.Helper()
	client := ecs.NewFromConfig(cfg)
	labWait(t, 5*time.Minute, "released task to stop", func(ctx context.Context) (bool, error) {
		out, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &name, Tasks: []string{task}})
		if err != nil || len(out.Tasks) != 1 || aws.ToString(out.Tasks[0].TaskArn) != task {
			return false, err
		}
		return aws.ToString(out.Tasks[0].LastStatus) == "STOPPED", nil
	})
	t.Log("released task stopped", task)
}

func exerciseLabScale(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, service string, connect func(string) (*pgx.Conn, func())) {
	t.Helper()
	client := ecs.NewFromConfig(cfg)
	ctx := t.Context()
	scale := func(desired int32) {
		t.Helper()
		out, err := client.UpdateService(ctx, &ecs.UpdateServiceInput{Cluster: &name, Service: &name, DesiredCount: &desired})
		if err != nil || out.Service == nil || out.Service.DesiredCount != desired {
			t.Fatal("set desired ECS task count", desired, err)
		}
	}
	const ready = `SELECT p.compute_id,p.display_id FROM control.service_runs r
		JOIN control.integration_publishers p USING(publisher_identity_id)
		WHERE r.service_id=$1 AND r.closed_at IS NULL AND r.state='ready' AND r.healthy
		AND p.lease_expires_at>clock_timestamp() AND p.compute_id<>$2`
	var original, first, extra, pin string
	if err := f.inspect.QueryRowContext(ctx, ready, service, "").Scan(&original, &first); err != nil {
		t.Fatal("read primary task", err)
	}
	scale(2)
	waitLabService(t, cfg, name, 2)
	labWait(t, time.Minute, "additional publisher", func(ctx context.Context) (bool, error) {
		err := f.inspect.QueryRowContext(ctx, ready, service, original).Scan(&extra, &pin)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return err == nil, err
	})
	if pin == first || pin == "" {
		t.Fatal("scale-out reused the original display ID")
	}
	c, stop := connect(pin)
	defer stop()
	defer c.Close(ctx)
	probe := newPostgresContinuityProbe(t, ctx, c)
	probe.check(t, ctx)
	checkLabProtection(t, client, name, original, extra)
	scale(1)
	checkLabProtection(t, client, name, original, extra)
	probe.check(t, ctx)
	probe.commit(t, ctx)
	t.Logf("scale-in requested with protected publishers %s and %s; pinned backend %d committed", first, pin, probe.pid)
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	stop()
	waitLabTaskStopped(t, cfg, name, extra)
	waitLabService(t, cfg, name, 1)
	checkLabProtection(t, client, name, original)
}
