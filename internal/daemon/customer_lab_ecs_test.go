package daemon

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/activation"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"golang.org/x/sync/errgroup"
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

func startLabRollout(t *testing.T, client *ecs.Client, name string) string {
	t.Helper()
	out, err := client.UpdateService(t.Context(), &ecs.UpdateServiceInput{Cluster: &name, Service: &name, ForceNewDeployment: true})
	if err != nil || out.Service == nil {
		t.Fatal("start replacement deployment", err)
	}
	for _, d := range out.Service.Deployments {
		if id, ok := strings.CutPrefix(aws.ToString(d.Id), "ecs-svc/"); ok && id != "" && aws.ToString(d.Status) == "PRIMARY" {
			return strings.Replace(aws.ToString(out.Service.ServiceArn), ":service/", ":service-revision/", 1) + "/" + id
		}
	}
	t.Fatal("missing primary service revision")
	return ""
}

func waitLabWithdrawal(t *testing.T, warning <-chan time.Time) time.Time {
	t.Helper()
	select {
	case deadline := <-warning:
		if remaining := time.Until(deadline); remaining <= 2*time.Minute || remaining > 3*time.Minute+time.Second {
			t.Fatal("unexpected lab withdrawal deadline", remaining)
		}
		t.Log("planned withdrawal with", time.Until(deadline), "remaining")
		return deadline
	case <-time.After(6 * time.Minute):
		t.Fatal("no withdrawal after deployment")
		return time.Time{}
	}
}

// roll back only the new deployment, while ECS still reports it in progress.
// the same source run must keep both its existing transaction and admission.
func exerciseLabRollback(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, service string, held *postgresContinuityProbe) {
	t.Helper()
	client := ecs.NewFromConfig(cfg)
	const current = `SELECT r.id,p.compute_id FROM control.service_runs r
		JOIN control.integration_publishers p USING(publisher_identity_id)
		WHERE r.service_id=$1 AND r.state='ready' AND r.healthy AND r.closed_at IS NULL
		AND p.lease_expires_at>clock_timestamp()
		AND NOT EXISTS(SELECT 1 FROM control.service_run_withdrawals w WHERE w.service_run_id=r.id)`
	var run, task string
	if err := f.inspect.QueryRowContext(t.Context(), current, service).Scan(&run, &task); err != nil {
		t.Fatal("read source before rollback", err)
	}
	checkLabProtection(t, client, name, task)
	target := startLabRollout(t, client, name)
	var arn string
	labWait(t, 5*time.Minute, "rollback of the in-progress revision", func(ctx context.Context) (bool, error) {
		out, err := client.ListServiceDeployments(ctx, &ecs.ListServiceDeploymentsInput{Cluster: &name, Service: &name})
		if err != nil {
			return false, err
		}
		for _, d := range out.ServiceDeployments {
			if aws.ToString(d.TargetServiceRevisionArn) != target || arn != "" && aws.ToString(d.ServiceDeploymentArn) != arn {
				continue
			}
			switch d.Status {
			case types.ServiceDeploymentStatusInProgress:
				if arn == "" {
					arn = aws.ToString(d.ServiceDeploymentArn)
					stopped, err := client.StopServiceDeployment(ctx, &ecs.StopServiceDeploymentInput{
						ServiceDeploymentArn: &arn, StopType: types.StopServiceDeploymentStopTypeRollback,
					})
					if err != nil || arn == "" || aws.ToString(stopped.ServiceDeploymentArn) != arn {
						t.Fatal("request ECS rollback", err)
					}
					t.Log("requested rollback before deployment success", arn)
				}
			case types.ServiceDeploymentStatusRollbackSuccessful:
				return arn != "", nil
			case types.ServiceDeploymentStatusPending, types.ServiceDeploymentStatusRollbackRequested, types.ServiceDeploymentStatusRollbackInProgress:
			default:
				t.Fatal("unexpected deployment outcome during rollback", d.Status)
			}
		}
		return false, nil
	})
	waitLabService(t, cfg, name, 1)
	var afterRun, afterTask string
	if err := f.inspect.QueryRowContext(t.Context(), current, service).Scan(&afterRun, &afterTask); err != nil || run != afterRun || task != afterTask {
		t.Fatal("rollback replaced or withdrew the source", err)
	}
	checkLabProtection(t, client, name, task)
	held.check(t, t.Context())
	t.Logf("rollback succeeded; source run %s retained PostgreSQL backend %d and admission", run, held.pid)
}

// keep a transaction open past the advertised deadline. the original socket
// must close, PostgreSQL must abort that transaction, and the replacement on
// the same listener must still be able to commit.
func exerciseLabCutoff(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, service string, warning <-chan time.Time, open func() *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	source := open()
	defer source.Close(ctx)
	held := newPostgresContinuityProbe(t, ctx, source)
	held.check(t, ctx)
	client := ecs.NewFromConfig(cfg)
	var run, task string
	if err := f.inspect.QueryRowContext(ctx, `SELECT r.id,p.compute_id FROM control.service_runs r
		JOIN control.integration_publishers p USING(publisher_identity_id)
		WHERE r.service_id=$1 AND r.state='ready' AND r.closed_at IS NULL AND r.healthy
		AND p.lease_expires_at>clock_timestamp()`, service).Scan(&run, &task); err != nil {
		t.Fatal("read cutoff source", err)
	}
	checkLabProtection(t, client, name, task)
	startLabRollout(t, client, name)
	until := waitLabWithdrawal(t, warning)
	var saved time.Time
	// the connector translates control time into a conservative local
	// deadline using the start of its renewal request.
	if err := f.inspect.QueryRowContext(ctx, `SELECT drain_until FROM control.service_run_withdrawals WHERE service_run_id=$1`, run).Scan(&saved); err != nil || saved.Sub(until).Abs() > 2*time.Second {
		t.Fatal("connector deadline differs from source withdrawal", saved, until, err)
	}
	next := open()
	defer next.Close(ctx)
	replacement := newPostgresContinuityProbe(t, ctx, next)
	replacement.check(t, ctx)
	t.Logf("holding backend %d until cutoff; replacement backend %d", held.pid, replacement.pid)
	labWait(t, time.Until(until), "source transaction still usable near cutoff", func(ctx context.Context) (bool, error) {
		held.check(t, ctx)
		return time.Until(until) < 10*time.Second, nil
	})
	checkLabProtection(t, client, name, task)
	wait, cancel := context.WithDeadline(ctx, until.Add(15*time.Second))
	defer cancel()
	_, err := source.WaitForNotification(wait)
	if err == nil || wait.Err() != nil || time.Now().Before(until.Add(-time.Second)) {
		t.Fatal("expected source disconnect at the announced deadline", time.Until(until), err)
	}
	labWait(t, 15*time.Second, "original transaction aborted", func(ctx context.Context) (bool, error) {
		var aborted bool
		err := f.inspect.QueryRowContext(ctx, `SELECT pg_xact_status($1::text::xid8)='aborted'
			AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$2)`, strconv.FormatInt(held.txid, 10), held.pid).Scan(&aborted)
		return aborted, err
	})
	replacement.check(t, ctx)
	replacement.commit(t, ctx)
	t.Logf("forced cutoff aborted backend %d; backend %d committed on the same listener", held.pid, replacement.pid)
	waitLabTaskStopped(t, cfg, name, task)
	waitLabService(t, cfg, name, 1)
	fresh := open()
	defer fresh.Close(ctx)
	if err := fresh.Ping(ctx); err != nil {
		t.Fatal("fresh connection after cutoff", err)
	}
	t.Log("same listener accepted new traffic after the source task stopped")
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

func setLabCount(t *testing.T, client *ecs.Client, name string, desired int32) {
	t.Helper()
	out, err := client.UpdateService(t.Context(), &ecs.UpdateServiceInput{Cluster: &name, Service: &name, DesiredCount: &desired})
	if err != nil || out.Service == nil || out.Service.DesiredCount != desired {
		t.Fatal("set desired ECS task count", desired, err)
	}
}

// deliver duplicate activation requests to the approved launcher while an
// independent scale-out changes desired count from one to two. bypass control's
// coalescing in this fixture so the launcher sees both requests.
func scaleOutWithLabDemand(t *testing.T, f *privateSeparatedFixture, client *ecs.Client, name string) {
	t.Helper()
	ctx := t.Context()
	var d controlstate.PublisherDemand
	err := f.inspect.QueryRowContext(ctx, `SELECT a.id,proof.id,proof.launcher_arn,i.region
		FROM control.integrations i
		JOIN control.integration_installations proof ON i.installation_id=proof.id
		JOIN control.integration_assignments a ON a.integration_id=i.id
		WHERE proof.requested_name=$1 AND a.revoked_at IS NULL`, name).
		Scan(&d.AssignmentID, &d.Reference, &d.LauncherARN, &d.Region)
	if err != nil {
		t.Fatal("read approved launcher", err)
	}
	d.ActivationID, err = opaqueid.New(opaqueid.ActivationPrefix)
	if err != nil {
		t.Fatal(err)
	}
	d.LaunchBefore = time.Now().Add(20 * time.Second)
	launcher := activation.New()
	var g errgroup.Group
	for range 2 {
		g.Go(func() error { return launcher.Dispatch(ctx, d) })
	}
	out, updateErr := client.UpdateService(ctx, &ecs.UpdateServiceInput{Cluster: &name, Service: &name, DesiredCount: aws.Int32(2)})
	if err := errors.Join(updateErr, g.Wait()); err != nil || out == nil || out.Service == nil || out.Service.DesiredCount != 2 {
		t.Fatal("scale out alongside duplicate activations", err)
	}
}

func exerciseLabScale(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, service string, connect func(string) (*pgx.Conn, func())) {
	t.Helper()
	client := ecs.NewFromConfig(cfg)
	ctx := t.Context()
	const ready = `SELECT p.compute_id,p.display_id FROM control.service_runs r
		JOIN control.integration_publishers p USING(publisher_identity_id)
		WHERE r.service_id=$1 AND r.closed_at IS NULL AND r.state='ready' AND r.healthy
		AND p.lease_expires_at>clock_timestamp() AND p.compute_id<>$2`
	var original, first, extra, pin string
	if err := f.inspect.QueryRowContext(ctx, ready, service, "").Scan(&original, &first); err != nil {
		t.Fatal("read primary task", err)
	}
	scaleOutWithLabDemand(t, f, client, name)
	waitLabService(t, cfg, name, 2)
	t.Log("two tasks running after concurrent activation requests and scale-out")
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
	setLabCount(t, client, name, 1)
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
