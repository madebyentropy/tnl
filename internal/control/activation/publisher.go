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
	"github.com/madebyentropy/tnl/internal/transport/publisherwake"
)

type invoker interface {
	Invoke(context.Context, *lambda.InvokeInput, ...func(*lambda.Options)) (*lambda.InvokeOutput, error)
}

type Launcher struct {
	client func(context.Context, string) (invoker, error)
}

func New() *Launcher {
	return &Launcher{client: func(ctx context.Context, region string) (invoker, error) {
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
		if err != nil {
			return nil, err
		}
		return lambda.NewFromConfig(cfg), nil
	}}
}

var errUnconfirmed = errors.New("customer launcher did not confirm publisher state")

func (l *Launcher) Dispatch(ctx context.Context, d state.PublisherDemand) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	now := time.Now()
	request := publisherwake.Request{
		ID: d.ActivationID, AssignmentID: d.AssignmentID, Reference: d.Reference, ExpiresAt: d.LaunchBefore.Unix(),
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
	if !time.Now().Before(d.LaunchBefore) {
		return errUnconfirmed
	}
	reply, err := client.Invoke(ctx, &lambda.InvokeInput{
		InvocationType: types.InvocationTypeRequestResponse, FunctionName: &d.LauncherARN, Payload: payload,
	})
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	var result publisherwake.Result
	if err != nil || reply == nil || reply.StatusCode != 200 || reply.FunctionError != nil || len(reply.Payload) > 1024 ||
		json.Unmarshal(reply.Payload, &result, json.RejectUnknownMembers(true)) != nil || result.ID != request.ID {
		return errUnconfirmed
	}
	return nil
}
