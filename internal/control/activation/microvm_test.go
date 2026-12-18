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
	"github.com/madebyentropy/tnl/internal/transport/microvm"
)

const vm = "microvm-01234567-89ab-cdef-0123-456789abcdef"

type customerLauncher struct {
	requests       []microvm.Request
	reply          lambda.InvokeOutput
	started, ended int
	onInvoke       func()
}

func (c *customerLauncher) Invoke(_ context.Context, in *lambda.InvokeInput, _ ...func(*lambda.Options)) (*lambda.InvokeOutput, error) {
	var req microvm.Request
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
	customer := &customerLauncher{onInvoke: cancel, reply: lambda.InvokeOutput{StatusCode: 200, Payload: []byte(`{"status":"starting","microvm_id":"` + vm + `"}`)}}
	l := New(customer)
	l.client = func(context.Context, string) (invoker, error) { return customer, nil }
	d := state.MicroVMDemand{AssignmentID: "ia_0123456789abcdefghijkl", ActivationID: "act_0123456789abcdefghijkl", Reference: "setup_0123456789abcdefghijkl", LauncherARN: "paired-launcher", Region: "us-west-2", LaunchBefore: time.Now().Add(time.Minute)}
	for range 2 {
		if err := l.Dispatch(ctx, d); !errors.Is(err, context.Canceled) || len(customer.requests) != 1 || customer.started != 0 || customer.ended != 0 {
			t.Fatal("canceled launch was confirmed or retried", err)
		}
	}
}

func (c *customerLauncher) RecordMicroVMLaunch(_ context.Context, demand state.MicroVMDemand, id string) error {
	if id != vm || demand.ActivationID != c.requests[0].ID {
		return errors.New("wrong launch")
	}
	c.started++
	return nil
}

func (c *customerLauncher) ConfirmMicroVMTermination(_ context.Context, assignment, activation, id string, now time.Time) error {
	if id != vm || activation != c.requests[0].ID || assignment != c.requests[0].AssignmentID {
		return errors.New("wrong termination")
	}
	c.ended++
	return nil
}

func TestDispatchDoesNotReleaseAmbiguousOrLiveVM(t *testing.T) {
	customer := &customerLauncher{}
	l := New(customer)
	l.client = func(_ context.Context, region string) (invoker, error) {
		if region != "us-west-2" {
			t.Fatal(region)
		}
		return customer, nil
	}
	ctx := t.Context()
	d := state.MicroVMDemand{AssignmentID: "ia_0123456789abcdefghijkl", ActivationID: "act_0123456789abcdefghijkl",
		Reference: "setup_0123456789abcdefghijkl", LauncherARN: "paired-launcher", Region: "us-west-2", LaunchBefore: time.Now().Add(time.Minute)}
	customer.reply = lambda.InvokeOutput{StatusCode: 200, Payload: []byte(`{"status":"starting","microvm_id":"` + vm + `"}`), FunctionError: aws.String("Unhandled")}
	if err := l.Dispatch(ctx, d); err == nil || customer.started != 0 {
		t.Fatal("accepted a function error")
	}
	customer.reply.FunctionError = nil
	if err := l.Dispatch(ctx, d); err != nil || customer.started != 1 || customer.requests[0] != customer.requests[1] || customer.requests[0].Action != "start" {
		t.Fatal("lost response changed request", err)
	}
	d.LaunchBefore = time.Now().Add(-time.Minute)
	if err := l.Dispatch(ctx, d); err == nil || len(customer.requests) != 2 {
		t.Fatal("dispatched a late start")
	}
	d.MicroVMID, d.Draining = vm, true
	for _, reply := range []string{
		`{"status":"terminated","microvm_id":"microvm-99999999-89ab-cdef-0123-456789abcdef"}`,
		`{"status":"starting","microvm_id":"` + vm + `"}`,
		`{"status":"terminated","microvm_id":"` + vm + `","status":"terminated"}`,
		`{}`,
	} {
		customer.reply.Payload = []byte(reply)
		if err := l.Dispatch(ctx, d); err == nil {
			t.Fatal("accepted ambiguous observation")
		}
	}
	customer.reply.Payload = []byte(`{"status":"active","microvm_id":"` + vm + `"}`)
	if err := l.Dispatch(ctx, d); err != nil || customer.ended != 0 {
		t.Fatal("released active VM", err)
	}
	customer.reply.Payload = []byte(`{"status":"terminated","microvm_id":"` + vm + `"}`)
	if err := l.Dispatch(ctx, d); err != nil || customer.ended != 1 {
		t.Fatal("failed to release terminated VM", err)
	}
	for _, req := range customer.requests[2:] {
		if req.Action != "observe" || req.MicroVM != vm {
			t.Fatal("started a VM during retirement")
		}
	}
}
