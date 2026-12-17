package main

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms"
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms/types"
)

const testVM = "microvm-01234567-89ab-cdef-0123-456789abcdef"

type launches struct {
	requests []*lambdamicrovms.RunMicrovmInput
	observed *lambdamicrovms.GetMicrovmOutput
}

func (c *launches) RunMicrovm(_ context.Context, input *lambdamicrovms.RunMicrovmInput, _ ...func(*lambdamicrovms.Options)) (*lambdamicrovms.RunMicrovmOutput, error) {
	c.requests = append(c.requests, input)
	return &lambdamicrovms.RunMicrovmOutput{MicrovmId: aws.String(testVM)}, nil
}

func (c *launches) GetMicrovm(_ context.Context, input *lambdamicrovms.GetMicrovmInput, _ ...func(*lambdamicrovms.Options)) (*lambdamicrovms.GetMicrovmOutput, error) {
	if aws.ToString(input.MicrovmIdentifier) != testVM {
		return nil, fmt.Errorf("unexpected VM")
	}
	return c.observed, nil
}

func TestLaunchRetryUsesFixedActivationAndInfrastructure(t *testing.T) {
	client := new(launches)
	l := launcher{client: client, image: "image", version: "1.0", role: "role", ingress: "none", egress: "vpc", lifetime: 90}
	const activation = "act_0123456789abcdefghijkl"
	const fields = `"activation_id":"` + activation + `","assignment_id":"ia_0123456789abcdefghijkl","reference":"setup_0123456789abcdefghijkl"`
	deadline := time.Now().Add(time.Minute).Unix()
	demand := fmt.Sprintf(`{%s,"expires_at":%d}`, fields, deadline)
	for _, raw := range []string{
		`{}`,
		demand,
		`{` + fields + `,"action":"start","expires_at":1}`,
		fmt.Sprintf(`{%s,"action":"observe","expires_at":%d}`, fields, deadline),
		fmt.Sprintf(`{%s,"action":"start","expires_at":%d,"microvm_id":%q}`, fields, deadline, testVM),
		fmt.Sprintf(`{%s,"action":"start","expires_at":%d,"role":"different"}`, fields, deadline),
		fmt.Sprintf(`{%s,"action":"start","expires_at":%d,"expires_at":%d}`, fields, deadline, deadline),
	} {
		if result, err := l.handle(t.Context(), []byte(raw)); err == nil && result.Status != "expired" {
			t.Fatal("accepted invalid activation")
		}
	}
	if len(client.requests) != 0 {
		t.Fatal("invalid activation reached compute")
	}
	for _, raw := range []string{`{"action":"start",` + demand[1:], fmt.Sprintf(`{"expires_at":%d,%s,"action":"start"}`, deadline, fields)} {
		reply, err := l.handle(t.Context(), []byte(raw))
		if err != nil || reply.MicroVM != testVM {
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

func TestObserveOnlyConfirmsTheExactTerminatedPublisher(t *testing.T) {
	client := new(launches)
	l := launcher{client: client, image: "image", role: "role"}
	raw := []byte(fmt.Sprintf(`{"action":"observe","activation_id":"act_0123456789abcdefghijkl","assignment_id":"ia_0123456789abcdefghijkl","reference":"setup_0123456789abcdefghijkl","expires_at":%d,"microvm_id":%q}`, time.Now().Add(time.Minute).Unix(), testVM))
	for _, state := range (types.MicrovmState("")).Values() {
		client.observed = &lambdamicrovms.GetMicrovmOutput{MicrovmId: aws.String(testVM), ImageArn: &l.image, ExecutionRoleArn: &l.role, State: state}
		got, err := l.handle(t.Context(), raw)
		if err != nil || got.MicroVM != testVM || (got.Status == "terminated") != (state == types.MicrovmStateTerminated) {
			t.Fatal(state, got, err)
		}
	}
	for _, field := range []**string{&client.observed.MicrovmId, &client.observed.ImageArn, &client.observed.ExecutionRoleArn} {
		saved := *field
		*field = aws.String("wrong")
		if _, err := l.handle(t.Context(), raw); err == nil {
			t.Fatal("accepted an unrelated observation")
		}
		*field = saved
	}
	if len(client.requests) != 0 {
		t.Fatal("observation started compute")
	}
}
