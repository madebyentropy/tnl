package main

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms"
)

type launches struct {
	requests []*lambdamicrovms.RunMicrovmInput
}

func (c *launches) RunMicrovm(_ context.Context, input *lambdamicrovms.RunMicrovmInput, _ ...func(*lambdamicrovms.Options)) (*lambdamicrovms.RunMicrovmOutput, error) {
	c.requests = append(c.requests, input)
	return &lambdamicrovms.RunMicrovmOutput{MicrovmId: aws.String("mvm-test")}, nil
}

func TestLaunchRetryUsesFixedActivationAndInfrastructure(t *testing.T) {
	client := new(launches)
	l := launcher{client: client, image: "image", version: "1.0", role: "role", ingress: "none", egress: "vpc", lifetime: 90}
	const activation = "act_0123456789abcdefghijkl"
	const fields = `"activation_id":"` + activation + `","assignment_id":"ia_0123456789abcdefghijkl"`
	deadline := time.Now().Add(time.Minute).Unix()
	demand := fmt.Sprintf(`{%s,"expires_at":%d}`, fields, deadline)
	for _, raw := range []string{
		`{}`,
		`{` + fields + `,"expires_at":1}`,
		fmt.Sprintf(`{%s,"expires_at":%d,"role":"different"}`, fields, deadline),
		fmt.Sprintf(`{%s,"expires_at":%d,"expires_at":%d}`, fields, deadline, deadline),
	} {
		if result, err := l.handle(t.Context(), []byte(raw)); err == nil && result.Status != "expired" {
			t.Fatal("accepted invalid activation")
		}
	}
	if len(client.requests) != 0 {
		t.Fatal("invalid activation reached compute")
	}
	for _, raw := range []string{demand, fmt.Sprintf(`{"expires_at":%d,%s}`, deadline, fields)} {
		reply, err := l.handle(t.Context(), []byte(raw))
		if err != nil || reply.MicroVM != "mvm-test" {
			t.Fatal(reply, err)
		}
	}
	for _, input := range client.requests {
		if aws.ToString(input.ClientToken) != activation || aws.ToString(input.RunHookPayload) != demand ||
			aws.ToString(input.ExecutionRoleArn) != l.role || aws.ToString(input.ImageVersion) != l.version ||
			aws.ToString(input.ImageIdentifier) != l.image || aws.ToInt32(input.MaximumDurationInSeconds) != l.lifetime ||
			!slices.Equal(input.EgressNetworkConnectors, []string{l.egress}) || !slices.Equal(input.IngressNetworkConnectors, []string{l.ingress}) {
			t.Fatal("retry changed launch identity or stack configuration")
		}
	}
}
