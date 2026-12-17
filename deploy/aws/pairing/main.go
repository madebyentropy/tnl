// CloudFormation reports infrastructure and returns a review URL. only the
// team administrator who opens that URL can approve the installation.
package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/cfn"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type reporter interface {
	ControlURL() string
	ReportIntegrationInstallation(context.Context, controlv1.IntegrationInstallation) (controlv1.IntegrationReference, error)
}

type pairing struct {
	control      reporter
	credentials  aws.CredentialsProvider
	installation controlv1.IntegrationInstallation
}

func (p pairing) handle(ctx context.Context, event cfn.Event) (string, map[string]any, error) {
	if event.RequestType == cfn.RequestDelete {
		// stack deletion cannot authorize changes in the team's account.
		return event.PhysicalResourceID, nil, nil
	}
	if (event.RequestType != cfn.RequestCreate && event.RequestType != cfn.RequestUpdate) ||
		event.StackID != p.installation.StackArn || event.LogicalResourceID != "Installation" || event.ResourceType != "Custom::TnlInstallation" {
		return "", nil, errors.New("unexpected tnl installation")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	credentials, err := p.credentials.Retrieve(ctx)
	if err != nil {
		return "", nil, errors.New("could not read the pairing role")
	}
	body := p.installation
	mode, ok := event.ResourceProperties["OnDemand"].(string)
	if !ok || mode != "true" && mode != "false" {
		return "", nil, errors.New("missing tnl activation mode")
	}
	body.OnDemand = new(mode == "true")
	body.Evidence, err = integrationproof.AWSInstallation(ctx, p.control.ControlURL(), body, credentials, time.Now())
	if err != nil {
		return "", nil, errors.New("could not sign the installation report")
	}
	ref, err := p.control.ReportIntegrationInstallation(ctx, body)
	if err != nil {
		return "", nil, errors.New("could not report the stack to tnl; check the control URL, team, account, region and pairing role")
	}
	if !opaqueid.Valid(ref.Reference, opaqueid.IntegrationSetupPrefix) || ref.SetupUrl != p.control.ControlURL()+"/setup/"+ref.Reference || !ref.ApproveBefore.After(time.Now()) {
		return "", nil, errors.New("invalid installation review URL")
	}
	return ref.Reference, map[string]any{"SetupUrl": ref.SetupUrl}, nil
}

func handle(ctx context.Context, event cfn.Event) (string, map[string]any, error) {
	if event.RequestType == cfn.RequestDelete {
		return event.PhysicalResourceID, nil, nil
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return "", nil, errors.New("AWS configuration unavailable")
	}
	c, err := control.New(os.Getenv("CONTROL_URL"), nil, "")
	if err != nil {
		return "", nil, errors.New("invalid control URL")
	}
	p := pairing{control: c, credentials: cfg.Credentials, installation: controlv1.IntegrationInstallation{
		Team: os.Getenv("TEAM"), IntegrationId: os.Getenv("REGISTRATION"), StackArn: os.Getenv("STACK_ARN"), RuntimeRoleId: os.Getenv("ROLE_ID"),
		Spec: controlv1.IntegrationSpec{Name: os.Getenv("INTEGRATION"), Compute: "ecs", Provider: "aws", AccountId: os.Getenv("ACCOUNT"), Region: cfg.Region},
	}}
	return p.handle(ctx, event)
}

func main() {
	wrapped := cfn.LambdaWrap(handle)
	lambda.Start(func(ctx context.Context, event cfn.Event) error {
		// never return a failed PUT's presigned response URL to Lambda logs.
		if _, err := wrapped(ctx, event); err != nil {
			return errors.New("could not notify CloudFormation")
		}
		return nil
	})
}
