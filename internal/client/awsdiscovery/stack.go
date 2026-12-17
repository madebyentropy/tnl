package awsdiscovery

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
)

// Stack describes deployed inputs, not the effective IAM policy, network
// reachability, or the state of a publisher. an absent input is unknown.
type Stack struct {
	parameters map[string]string
}

func (s Stack) Lookup(parameter, resource string) string {
	value, ok := s.parameters[parameter]
	if !ok {
		return "unknown"
	}
	for entry := range strings.SplitSeq(value, ",") {
		if strings.TrimSpace(entry) == resource {
			return "configured"
		}
	}
	return "missing"
}

func (s Stack) Capacity() (minTasks, maxTasks int, public, known bool) {
	minTasks, minErr := strconv.Atoi(s.parameters["MinTasks"])
	maxTasks, maxErr := strconv.Atoi(s.parameters["MaxTasks"])
	egress := s.parameters["PublicEgress"]
	known = minErr == nil && maxErr == nil && minTasks >= 0 && maxTasks >= max(1, minTasks) &&
		(egress == "None" || egress == "ServiceManaged")
	return minTasks, maxTasks, egress == "ServiceManaged", known
}

// Inspect authenticates once for the stack and any subsequent target lookups.
// a profile can read a target even when it cannot describe the stack.
func Inspect(ctx context.Context, profile string, account Account, id string) (aws.Config, Stack, error) {
	if profile == "" || !accountID.MatchString(account.ID) || !validRegion(account.Region) {
		return aws.Config{}, Stack{}, ErrProfile
	}
	cfg, _, err := verifiedProfile(ctx, profile, account)
	if err != nil {
		return aws.Config{}, Stack{}, err
	}
	if id == "" {
		return cfg, Stack{}, nil
	}
	a, err := arn.Parse(id)
	if err != nil || a.Partition != "aws" || a.Service != "cloudformation" || a.AccountID != account.ID ||
		a.Region != account.Region || !strings.HasPrefix(a.Resource, "stack/") || strings.Count(a.Resource, "/") != 2 {
		return aws.Config{}, Stack{}, errors.New("the approved stack does not match the AWS integration")
	}
	out, err := cloudformation.NewFromConfig(cfg).DescribeStacks(ctx, &cloudformation.DescribeStacksInput{StackName: &id})
	if ctx.Err() != nil {
		return aws.Config{}, Stack{}, context.Cause(ctx)
	}
	if err != nil || out == nil || len(out.Stacks) != 1 || out.NextToken != nil {
		return cfg, Stack{}, nil
	}
	stack := out.Stacks[0]
	if aws.ToString(stack.StackId) != id || !slices.Contains([]types.StackStatus{
		types.StackStatusCreateComplete, types.StackStatusUpdateComplete, types.StackStatusUpdateRollbackComplete,
	}, stack.StackStatus) {
		return cfg, Stack{}, nil
	}
	result := Stack{parameters: map[string]string{}}
	for _, p := range stack.Parameters {
		key := aws.ToString(p.ParameterKey)
		switch key {
		case "RdsInstances", "RdsClusters", "EksClusters", "MinTasks", "MaxTasks", "PublicEgress":
			if p.ParameterValue != nil && *p.ParameterValue != "****" {
				result.parameters[key] = *p.ParameterValue
			}
		}
	}
	return cfg, result, nil
}
