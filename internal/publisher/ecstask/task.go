package ecstask

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/madebyentropy/tnl/internal/naming"
)

var errTask = errors.New("ecs: cannot confirm publisher task")

// Task describes the local container's immutable placement. control checks
// membership independently with the signed task and service requests.
type Task struct {
	ID, Cluster, Service        string
	arn, serviceARN, deployment string
	client                      *ecs.Client
}

func Identify(ctx context.Context, cfg aws.Config, uri, account, cluster, service string) (Task, error) {
	if !strings.HasPrefix(uri, "http://169.254.170.2/v4/") || !naming.ValidServiceName(cluster) || !naming.ValidServiceName(service) {
		return Task{}, errTask
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri+"/task", nil)
	if err != nil {
		return Task{}, errTask
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return Task{}, errTask
	}
	var meta struct {
		TaskARN string `json:"TaskARN"`
	}
	err = json.UnmarshalRead(http.MaxBytesReader(nil, resp.Body, 64<<10), &meta)
	resp.Body.Close()
	prefix := "arn:aws:ecs:" + cfg.Region + ":" + account + ":"
	id, ok := strings.CutPrefix(meta.TaskARN, prefix+"task/"+cluster+"/")
	if resp.StatusCode != 200 || err != nil || !ok || len(id) != 32 {
		return Task{}, errTask
	}
	t := Task{ID: id, Cluster: cluster, Service: service, arn: meta.TaskARN, serviceARN: prefix + "service/" + cluster + "/" + service, client: ecs.NewFromConfig(cfg)}
	// a container can start before the scheduler reports its task running.
	for {
		out, err := t.client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &t.Cluster, Tasks: []string{id}})
		if err == nil && len(out.Tasks) == 1 && len(out.Failures) == 0 {
			task := out.Tasks[0]
			t.deployment = aws.ToString(task.StartedBy)
			if aws.ToString(task.TaskArn) != t.arn || aws.ToString(task.Group) != "service:"+service || !strings.HasPrefix(t.deployment, "ecs-svc/") || aws.ToString(task.DesiredStatus) != "RUNNING" {
				return Task{}, errTask
			}
			if aws.ToString(task.LastStatus) == "RUNNING" {
				return t, nil
			}
		}
		select {
		case <-ctx.Done():
			return Task{}, errTask
		case <-time.After(2 * time.Second):
		}
	}
}

// after early success ECS can omit the source revision entirely. a stale
// response describing the previous primary must never retire a starting task.
type rollout struct {
	task      Task
	created   time.Time
	candidate string
}

func (r *rollout) replaced(s types.Service, earlySuccess func(string) bool) bool {
	previous := r.candidate
	r.candidate = ""
	if aws.ToString(s.ServiceArn) != r.task.serviceARN || aws.ToString(s.Status) != "ACTIVE" {
		return false
	}
	var active *types.Deployment
	for i := range s.Deployments {
		d := &s.Deployments[i]
		if aws.ToString(d.Status) == "PRIMARY" {
			if active != nil {
				return false
			}
			active = d
		}
	}
	if active == nil || active.CreatedAt == nil || !strings.HasPrefix(aws.ToString(active.Id), "ecs-svc/") {
		return false
	}
	if aws.ToString(active.Id) == r.task.deployment {
		r.created = *active.CreatedAt
		return false
	}
	if r.created.IsZero() || !active.CreatedAt.After(r.created) || s.DesiredCount <= 0 ||
		active.DesiredCount != s.DesiredCount || active.RunningCount < s.DesiredCount {
		return false
	}
	// deferred cleanup leaves DescribeServices IN_PROGRESS while this very
	// task holds protection. match early success to the exact service revision,
	// including forced deployments which reuse the same task definition.
	if active.RolloutState != types.DeploymentRolloutStateCompleted {
		revision := strings.TrimPrefix(*active.Id, "ecs-svc/")
		if active.RolloutState != types.DeploymentRolloutStateInProgress || revision == "" ||
			!earlySuccess(strings.Replace(r.task.serviceARN, ":service/", ":service-revision/", 1)+"/"+revision) {
			return false
		}
	}
	r.candidate = aws.ToString(active.Id)
	return previous == r.candidate
}

func (t Task) earlySuccess(ctx context.Context, revision string) bool {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := t.client.ListServiceDeployments(call, &ecs.ListServiceDeploymentsInput{
		Cluster: &t.Cluster, Service: &t.Service, MaxResults: aws.Int32(1),
	})
	if err != nil || len(out.ServiceDeployments) != 1 {
		return false
	}
	d := out.ServiceDeployments[0]
	return d.Status == types.ServiceDeploymentStatusSuccessful &&
		aws.ToString(d.ServiceArn) == t.serviceARN && aws.ToString(d.TargetServiceRevisionArn) == revision
}

// WatchRollout reads current scheduler state, so a missed event cannot
// strand a protected source revision. require two matching observations.
func (t Task) WatchRollout(ctx context.Context, retire func()) {
	state := rollout{task: t}
	for ctx.Err() == nil {
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := t.client.DescribeServices(call, &ecs.DescribeServicesInput{Cluster: &t.Cluster, Services: []string{t.Service}})
		cancel()
		var s types.Service
		if err == nil && len(out.Services) == 1 && len(out.Failures) == 0 {
			s = out.Services[0]
		}
		if state.replaced(s, func(revision string) bool { return t.earlySuccess(ctx, revision) }) && ctx.Err() == nil {
			retire()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}
