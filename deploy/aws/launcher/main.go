// the customer owns this function. the caller can signal demand, never
// supply image, IAM, network, certificate store or capacity settings.
package main

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	json "encoding/json/v2"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms"
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms/types"
	"github.com/aws/smithy-go"
	"github.com/madebyentropy/tnl/internal/transport/microvm"
)

type compute interface {
	RunMicrovm(context.Context, *lambdamicrovms.RunMicrovmInput, ...func(*lambdamicrovms.Options)) (*lambdamicrovms.RunMicrovmOutput, error)
	GetMicrovm(context.Context, *lambdamicrovms.GetMicrovmInput, ...func(*lambdamicrovms.Options)) (*lambdamicrovms.GetMicrovmOutput, error)
}

type launcher struct {
	client                                          compute
	image, version, role, ingress, egress, logGroup string
	lifetime                                        int32
}

func (l launcher) handle(ctx context.Context, raw []byte) (microvm.Result, error) {
	var request microvm.Request
	if json.Unmarshal(raw, &request, json.RejectUnknownMembers(true)) != nil ||
		!(request.Action == "start" && request.MicroVM == "" || request.Action == "observe" && microvm.ValidID(request.MicroVM)) {
		return microvm.Result{}, errors.New("invalid activation")
	}
	if !request.Valid(time.Now()) {
		return microvm.Result{Status: "expired"}, nil
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(request.ExpiresAt, 0))
	defer cancel()
	if request.Action == "observe" {
		vm, err := l.client.GetMicrovm(ctx, &lambdamicrovms.GetMicrovmInput{MicrovmIdentifier: &request.MicroVM})
		if err != nil || vm == nil || aws.ToString(vm.MicrovmId) != request.MicroVM ||
			aws.ToString(vm.ImageArn) != l.image || aws.ToString(vm.ExecutionRoleArn) != l.role {
			return microvm.Result{}, errors.New("publisher state unavailable")
		}
		status := "active"
		if vm.State == types.MicrovmStateTerminated {
			status = "terminated"
		}
		return microvm.Result{Status: status, MicroVM: request.MicroVM}, nil
	}
	// control reuses the same activation for the entire cold start, including
	// concurrent requests for different services in the assigned environment.
	payload, err := json.Marshal(request.Activation)
	if err != nil || ctx.Err() != nil {
		return microvm.Result{Status: "expired"}, nil
	}
	vm, err := l.client.RunMicrovm(ctx, &lambdamicrovms.RunMicrovmInput{
		ImageIdentifier: &l.image, ImageVersion: &l.version, ExecutionRoleArn: &l.role,
		IngressNetworkConnectors: []string{l.ingress}, EgressNetworkConnectors: []string{l.egress},
		MaximumDurationInSeconds: &l.lifetime, ClientToken: &request.ID, RunHookPayload: aws.String(string(payload)),
		Logging: &types.LoggingMemberCloudWatch{Value: types.CloudWatchLogging{LogGroup: &l.logGroup}},
	})
	if err != nil {
		// report a bounded cause without exposing the SDK request or payload.
		var api smithy.APIError
		if errors.As(err, &api) {
			switch api.ErrorCode() {
			case "AccessDeniedException":
				return microvm.Result{}, errors.New("publisher launch permission denied")
			case "ValidationException":
				return microvm.Result{}, errors.New("invalid publisher infrastructure configuration")
			case "ThrottlingException", "ServiceQuotaExceededException":
				return microvm.Result{}, errors.New("publisher launch capacity unavailable")
			}
		}
		return microvm.Result{}, errors.New("publisher launch unavailable")
	}
	if vm == nil || !microvm.ValidID(aws.ToString(vm.MicrovmId)) {
		return microvm.Result{}, errors.New("publisher launch unavailable")
	}
	return microvm.Result{Status: "starting", MicroVM: *vm.MicrovmId}, nil
}

func (l launcher) Invoke(ctx context.Context, raw []byte) ([]byte, error) {
	reply, err := l.handle(ctx, raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(reply)
}

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background())
	duration, durationErr := strconv.Atoi(os.Getenv("MAX_SECONDS"))
	l := launcher{
		client: lambdamicrovms.NewFromConfig(cfg), image: os.Getenv("IMAGE_ARN"), version: os.Getenv("IMAGE_VERSION"),
		role: os.Getenv("PUBLISHER_ROLE"), ingress: os.Getenv("NO_INGRESS"), egress: os.Getenv("VPC_EGRESS"),
		logGroup: os.Getenv("PUBLISHER_LOG_GROUP"), lifetime: int32(duration),
	}
	if err != nil || durationErr != nil || duration < 1 || duration > 28800 ||
		l.image == "" || l.version == "" || l.role == "" || l.ingress == "" || l.egress == "" || l.logGroup == "" {
		panic("invalid publisher infrastructure configuration")
	}
	lambda.Start(l)
}
