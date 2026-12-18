// package activation invokes the customer launcher after control has committed
// an authorized demand. it has no permission to choose compute settings.
package activation

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/transport/microvm"
)

type Store interface {
	RecordMicroVMLaunch(context.Context, state.MicroVMDemand, string) error
	ConfirmMicroVMTermination(context.Context, string, string, string, time.Time) error
}

type invoker interface {
	Invoke(context.Context, *lambda.InvokeInput, ...func(*lambda.Options)) (*lambda.InvokeOutput, error)
}

type Launcher struct {
	store  Store
	client func(context.Context, string) (invoker, error)
}

func New(store Store) *Launcher {
	return &Launcher{store: store, client: func(ctx context.Context, region string) (invoker, error) {
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
		if err != nil {
			return nil, err
		}
		return lambda.NewFromConfig(cfg), nil
	}}
}

var errUnconfirmed = errors.New("customer launcher did not confirm publisher state")

func (l *Launcher) Dispatch(ctx context.Context, d state.MicroVMDemand) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	now := time.Now()
	request := microvm.Request{Action: "start", Activation: microvm.Activation{
		ID: d.ActivationID, AssignmentID: d.AssignmentID, Reference: d.Reference, ExpiresAt: d.LaunchBefore.Unix(),
	}}
	if d.MicroVMID != "" {
		if !microvm.ValidID(d.MicroVMID) || now.Before(d.LaunchBefore) {
			return errUnconfirmed
		}
		request.Action, request.MicroVM, request.ExpiresAt = "observe", d.MicroVMID, now.Add(15*time.Second).Unix()
	} else if d.Draining {
		return errUnconfirmed
	}
	if !request.Valid(now) || d.LauncherARN == "" || d.Region == "" {
		return errUnconfirmed
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	// finish before the next eligible dispatch. retries send the identical
	// activation. uncertain results never authorize a different activation.
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client, err := l.client(ctx, d.Region)
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return errUnconfirmed
	}
	if request.Action == "start" && !time.Now().Before(d.LaunchBefore) {
		return errUnconfirmed
	}
	reply, err := client.Invoke(ctx, &lambda.InvokeInput{
		InvocationType: types.InvocationTypeRequestResponse, FunctionName: &d.LauncherARN, Payload: payload,
	})
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	var result microvm.Result
	if err != nil || reply == nil || reply.StatusCode != 200 || reply.FunctionError != nil || len(reply.Payload) > 1024 ||
		json.Unmarshal(reply.Payload, &result, json.RejectUnknownMembers(true)) != nil || !microvm.ValidID(result.MicroVM) {
		return errUnconfirmed
	}
	if request.Action == "start" {
		if result.Status != "starting" {
			return errUnconfirmed
		}
		return l.store.RecordMicroVMLaunch(ctx, d, result.MicroVM)
	}
	if result.MicroVM != d.MicroVMID {
		return errUnconfirmed
	}
	switch result.Status {
	case "terminated":
		return l.store.ConfirmMicroVMTermination(ctx, d.AssignmentID, d.ActivationID, result.MicroVM, time.Now())
	case "active":
		return nil
	default:
		return errUnconfirmed
	}
}
