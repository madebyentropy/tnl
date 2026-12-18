package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"

	awsstack "github.com/madebyentropy/tnl/deploy/aws"
	"github.com/madebyentropy/tnl/internal/client/awsdiscovery"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/publisher/target/discovery"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type infrastructureReview struct {
	Integration string              `json:"integration"`
	Approval    string              `json:"approval"`
	CanUse      bool                `json:"can_use"`
	Region      string              `json:"region,omitempty"`
	Estimate    *monthlyEstimate    `json:"monthly_estimate,omitempty"`
	Targets     []targetRequirement `json:"targets,omitempty"`
	inspected   bool
}

type monthlyEstimate struct {
	MinTasks          int     `json:"min_tasks"`
	MaxTasks          int     `json:"max_tasks"`
	ComputeMin        float64 `json:"min_compute_usd"`
	ComputeMax        float64 `json:"max_compute_usd"`
	PublicIPv4PerTask float64 `json:"public_ipv4_per_task_usd"`
}

func stackEstimate(region string, stack awsdiscovery.Stack) *monthlyEstimate {
	minimum, maximum, public, known := stack.Capacity()
	if !known {
		return nil
	}
	low, _, ok := awsstack.MonthlyCost(region, minimum)
	if !ok {
		return nil
	}
	high, _, _ := awsstack.MonthlyCost(region, maximum)
	estimate := &monthlyEstimate{MinTasks: minimum, MaxTasks: maximum, ComputeMin: low, ComputeMax: high}
	if public {
		_, estimate.PublicIPv4PerTask, _ = awsstack.MonthlyCost(region, 1)
	}
	return estimate
}

type targetRequirement struct {
	Service  string `json:"service"`
	Target   string `json:"target"`
	Action   string `json:"action,omitempty"`
	Resource string `json:"resource,omitempty"`
	Stack    string `json:"stack,omitempty"`
	Metadata string `json:"metadata,omitempty"`
	Port     string `json:"port,omitempty"`
}

// report the desired integration even when the environment has never been
// pushed. an invisible integration must not prevent reviewing the project diff.
func (d *applyDiff) reviewInfrastructure(ctx context.Context, client *clientcontrol.Client, via *string, desired controlv1.ProjectConfiguration, profile string) error {
	if via == nil {
		if profile != "" {
			return integrationInput("Use --aws-profile with an AWS environment.")
		}
		return nil
	}
	review := &infrastructureReview{Integration: *via, Approval: "unknown"}
	d.Infrastructure = review
	i, err := client.IntegrationByName(ctx, d.Team, *via)
	if errors.Is(err, clientcontrol.ErrNotFound) && profile == "" {
		return nil
	}
	if err != nil {
		return err
	}
	review.Approval, review.CanUse = "pending", i.CanUse
	if i.Paired {
		review.Approval = "approved"
	}
	if i.Spec.Provider != "aws" {
		if profile != "" {
			return integrationInput("Use --aws-profile with an AWS environment.")
		}
		return nil
	}
	review.Region = i.Spec.Region
	account := awsdiscovery.Account{ID: i.Spec.AccountId, Region: i.Spec.Region}
	if profile == "" {
		return review.requirements(ctx, account, desired, awsdiscovery.Stack{}, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cfg, stack, err := awsdiscovery.Inspect(ctx, profile, account, i.ResourceId)
	if err != nil {
		return integrationInput(err.Error())
	}
	review.Estimate = stackEstimate(account.Region, stack)
	provider := discovery.AWS{Load: func(ctx context.Context, _ string) (discovery.Clients, error) {
		return discovery.ClientsFromConfig(ctx, cfg)
	}}
	return review.requirements(ctx, account, desired, stack, provider.Discover)
}

type metadataLookup func(context.Context, discovery.Request) (discovery.ResolvedTarget, error)

func (r *infrastructureReview) requirements(ctx context.Context, account awsdiscovery.Account, desired controlv1.ProjectConfiguration, stack awsdiscovery.Stack, lookup metadataLookup) error {
	r.inspected = lookup != nil
	for _, name := range slices.Sorted(maps.Keys(desired.Services)) {
		service := desired.Services[name]
		if service.TargetDiscovery == nil {
			host, port, err := net.SplitHostPort(diffAddress(service.Target))
			if err == nil {
				r.Targets = append(r.Targets, targetRequirement{Service: name, Target: host, Port: port})
			}
			continue
		}
		descriptor := *service.TargetDiscovery
		if descriptor.Region == "" {
			descriptor.Region = account.Region
		}
		service.TargetDiscovery = &descriptor
		request, err := deployment.AssignmentDiscovery(service)
		if err != nil || request.Region != account.Region {
			return integrationInput("Check the target selector and integration region for " + name + ".")
		}
		request.Account = account.ID
		req := targetRequirement{Service: name, Metadata: "unknown"}
		scope := account.Region + ":" + account.ID
		var parameter string
		switch {
		case request.Type == "eks":
			req.Target, parameter = "EKS "+request.Cluster, "EksClusters"
			req.Action, req.Resource = "eks:DescribeCluster", "arn:aws:eks:"+scope+":cluster/"+request.Cluster
			req.Port = "443"
		case request.Instance != "":
			req.Target, parameter = "RDS instance "+request.Instance, "RdsInstances"
			req.Action, req.Resource = "rds:DescribeDBInstances", "arn:aws:rds:"+scope+":db:"+request.Instance
		default:
			req.Target, parameter = "RDS cluster "+request.Cluster, "RdsClusters"
			req.Action, req.Resource = "rds:DescribeDBClusters", "arn:aws:rds:"+scope+":cluster:"+request.Cluster
		}
		req.Stack = stack.Lookup(parameter, req.Resource)
		if lookup != nil {
			target, err := lookup(ctx, request)
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if err == nil && target.ARN == req.Resource {
				req.Metadata = "verified"
				_, req.Port, _ = net.SplitHostPort(target.Address)
			} else if cause, ok := errors.AsType[*discovery.Error](err); ok {
				req.Metadata = string(cause.Kind)
			}
		}
		r.Targets = append(r.Targets, req)
	}
	return nil
}

func (r infrastructureReview) blocks() []clioutput.Block {
	title := "Integration: " + r.Integration + " (" + r.Approval + ")"
	if r.Region != "" {
		title += " in " + r.Region
	}
	if r.Approval == "approved" && !r.CanUse {
		title += ". You need permission to use it."
	}
	blocks := []clioutput.Block{clioutput.Text(title)}
	if m := r.Estimate; m != nil {
		text := fmt.Sprintf("Fargate: $%.2f/month at %s", m.ComputeMin, countState(m.MinTasks, "task", "tasks"))
		if m.MinTasks != m.MaxTasks {
			text += fmt.Sprintf(", $%.2f at %s", m.ComputeMax, countState(m.MaxTasks, "task", "tasks"))
		}
		text += " (730 hours, default size)."
		if m.PublicIPv4PerTask > 0 {
			text += fmt.Sprintf(" Public IPv4 adds $%.2f per task-month.", m.PublicIPv4PerTask)
		}
		blocks = append(blocks, clioutput.Text(text+" NAT, traffic and monitoring extra."))
	}
	if len(r.Targets) == 0 {
		return blocks
	}
	var rows [][]string
	hasLookup, missing := false, false
	for _, t := range r.Targets {
		port, stack, metadata := t.Port, t.Stack, t.Metadata
		if port == "" {
			port = "unknown"
		}
		if t.Action == "" {
			stack, metadata = "-", "-"
		} else {
			hasLookup = true
			missing = missing || stack == "missing"
		}
		rows = append(rows, []string{t.Service, t.Target, port, stack, metadata})
	}
	blocks = append(blocks, clioutput.Table([]string{"SERVICE", "TARGET", "TCP PORT", "STACK LOOKUP", "AWS METADATA"}, rows, ""))
	if missing {
		blocks = append(blocks, clioutput.Text("Add missing lookups to your integration's infrastructure and deploy it before pushing."))
	}
	if hasLookup && !r.inspected {
		blocks = append(blocks, clioutput.Text("Use --aws-profile PROFILE to check stack inputs and AWS target metadata."))
	} else if hasLookup {
		blocks = append(blocks, clioutput.Text("Checked with your profile. Publisher permissions and network access are untested."))
	}
	return blocks
}
