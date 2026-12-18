package activation

import (
	"context"
	"encoding/json/v2"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/transport/publisherwake"
)

type customerLauncher struct {
	requests []publisherwake.Request
	reply    lambda.InvokeOutput
	onInvoke func()
}

func (c *customerLauncher) Invoke(_ context.Context, in *lambda.InvokeInput, _ ...func(*lambda.Options)) (*lambda.InvokeOutput, error) {
	var req publisherwake.Request
	if aws.ToString(in.FunctionName) != "paired-launcher" ||
		json.Unmarshal(in.Payload, &req, json.RejectUnknownMembers(true)) != nil {
		return nil, errors.New("wrong launcher request")
	}
	c.requests = append(c.requests, req)
	if c.onInvoke != nil {
		c.onInvoke()
	}
	return &c.reply, nil
}

func TestCanceledDispatchRetainsUnknownOutcome(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	customer := &customerLauncher{onInvoke: cancel, reply: lambda.InvokeOutput{StatusCode: 200, Payload: []byte(`{"activation_id":"act_0123456789abcdefghijkl"}`)}}
	l := New()
	l.client = func(context.Context, string) (invoker, error) { return customer, nil }
	d := state.PublisherDemand{AssignmentID: "ia_0123456789abcdefghijkl", ActivationID: "act_0123456789abcdefghijkl", Reference: "setup_0123456789abcdefghijkl", LauncherARN: "paired-launcher", Region: "us-west-2", LaunchBefore: time.Now().Add(20 * time.Second)}
	for range 2 {
		if err := l.Dispatch(ctx, d); !errors.Is(err, context.Canceled) || len(customer.requests) != 1 {
			t.Fatal("canceled launch was confirmed or retried", err)
		}
	}
}

func TestDispatchRequiresMatchingConfirmation(t *testing.T) {
	customer := &customerLauncher{}
	l := New()
	l.client = func(_ context.Context, region string) (invoker, error) {
		if region != "us-west-2" {
			t.Fatal(region)
		}
		return customer, nil
	}
	ctx := t.Context()
	d := state.PublisherDemand{AssignmentID: "ia_0123456789abcdefghijkl", ActivationID: "act_0123456789abcdefghijkl",
		Reference: "setup_0123456789abcdefghijkl", LauncherARN: "paired-launcher", Region: "us-west-2", LaunchBefore: time.Now().Add(20 * time.Second)}
	customer.reply = lambda.InvokeOutput{StatusCode: 200, Payload: []byte(`{"activation_id":"act_0123456789abcdefghijkl"}`), FunctionError: aws.String("Unhandled")}
	if err := l.Dispatch(ctx, d); err == nil {
		t.Fatal("accepted a function error")
	}
	customer.reply.FunctionError = nil
	if err := l.Dispatch(ctx, d); err != nil || customer.requests[0] != customer.requests[1] {
		t.Fatal("lost response changed request", err)
	}
	for _, invalid := range []string{`{}`, `{"activation_id":"other"}`, `{"activation_id":"act_0123456789abcdefghijkl","extra":1}`, `{"activation_id":"","activation_id":"act_0123456789abcdefghijkl"}`} {
		customer.reply.Payload = []byte(invalid)
		if err := l.Dispatch(ctx, d); !errors.Is(err, errUnconfirmed) {
			t.Fatal("accepted invalid confirmation", err)
		}
	}
	d.LaunchBefore = time.Now()
	calls := len(customer.requests)
	if err := l.Dispatch(ctx, d); !errors.Is(err, errUnconfirmed) || len(customer.requests) != calls {
		t.Fatal("dispatched expired demand")
	}
}
