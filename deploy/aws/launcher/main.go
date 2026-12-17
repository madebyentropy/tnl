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
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

type demand struct {
	Activation string `json:"activation_id"`
	Assignment string `json:"assignment_id"`
	ExpiresAt  int64  `json:"expires_at"`
}

type result struct {
	Status  string `json:"status"`
	MicroVM string `json:"microvm_id,omitempty"`
}

type compute interface {
	RunMicrovm(context.Context, *lambdamicrovms.RunMicrovmInput, ...func(*lambdamicrovms.Options)) (*lambdamicrovms.RunMicrovmOutput, error)
}

type launcher struct {
	client                                          compute
	image, version, role, ingress, egress, logGroup string
	lifetime                                        int32
}

func (l launcher) handle(ctx context.Context, raw []byte) (result, error) {
	var request demand
	if json.Unmarshal(raw, &request, json.RejectUnknownMembers(true)) != nil ||
		!opaqueid.Valid(request.Activation, opaqueid.ActivationPrefix) ||
		!opaqueid.Valid(request.Assignment, opaqueid.IntegrationAssignmentPrefix) {
		return result{}, errors.New("invalid activation")
	}
	now := time.Now()
	until := time.Unix(request.ExpiresAt, 0)
	if !until.After(now) || until.After(now.Add(5*time.Minute)) {
		return result{Status: "expired"}, nil
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	// control reuses the same activation for the entire cold start, including
	// concurrent requests for different services in the assigned environment.
	payload, err := json.Marshal(request)
	if err != nil || ctx.Err() != nil {
		return result{Status: "expired"}, nil
	}
	vm, err := l.client.RunMicrovm(ctx, &lambdamicrovms.RunMicrovmInput{
		ImageIdentifier: &l.image, ImageVersion: &l.version, ExecutionRoleArn: &l.role,
		IngressNetworkConnectors: []string{l.ingress}, EgressNetworkConnectors: []string{l.egress},
		MaximumDurationInSeconds: &l.lifetime, ClientToken: &request.Activation, RunHookPayload: aws.String(string(payload)),
		Logging: &types.LoggingMemberCloudWatch{Value: types.CloudWatchLogging{LogGroup: &l.logGroup}},
	})
	if err != nil {
		// report a bounded cause without exposing the SDK request or payload.
		var api smithy.APIError
		if errors.As(err, &api) {
			switch api.ErrorCode() {
			case "AccessDeniedException":
				return result{}, errors.New("publisher launch permission denied")
			case "ValidationException":
				return result{}, errors.New("invalid publisher infrastructure configuration")
			case "ThrottlingException", "ServiceQuotaExceededException":
				return result{}, errors.New("publisher launch capacity unavailable")
			}
		}
		return result{}, errors.New("publisher launch unavailable")
	}
	if vm == nil || aws.ToString(vm.MicrovmId) == "" {
		return result{}, errors.New("publisher launch unavailable")
	}
	return result{Status: "starting", MicroVM: *vm.MicrovmId}, nil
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
