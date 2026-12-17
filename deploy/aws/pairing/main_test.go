package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/cfn"
	"github.com/aws/aws-sdk-go-v2/credentials"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type testReporter struct {
	report controlv1.IntegrationInstallation
	reply  controlv1.IntegrationReference
	err    error
	calls  int
}

func (*testReporter) ControlURL() string { return "https://control.test" }
func (c *testReporter) ReportIntegrationInstallation(_ context.Context, body controlv1.IntegrationInstallation) (controlv1.IntegrationReference, error) {
	c.calls++
	c.report = body
	return c.reply, c.err
}

func TestReportReturnsOnlyVerifiedReviewLocation(t *testing.T) {
	const ref = "setup_0123456789abcdefghijkl"
	c := &testReporter{}
	c.reply = controlv1.IntegrationReference{Reference: ref, SetupUrl: c.ControlURL() + "/setup/" + ref, ApproveBefore: time.Now().Add(time.Hour)}
	p := pairing{control: c, credentials: credentials.NewStaticCredentialsProvider("ASIA0123456789ABCDEF", "fixture", "fixture"), installation: controlv1.IntegrationInstallation{
		Team: "acme", StackArn: "arn:aws:cloudformation:us-west-2:123456789012:stack/office/00000000-1234-5678-9012-123456789abc",
		RuntimeRoleId: "AROA0123456789ABCDEFG", Spec: controlv1.IntegrationSpec{Provider: "aws", Compute: "ecs", Region: "us-west-2", AccountId: "123456789012", Name: "office"},
	}}
	e := cfn.Event{RequestType: cfn.RequestCreate, LogicalResourceID: "Installation", ResourceType: "Custom::TnlInstallation", StackID: p.installation.StackArn}
	e.ResourceProperties = map[string]any{"OnDemand": "false"}
	id, output, err := p.handle(t.Context(), e)
	if err != nil || id != ref || len(output) != 1 || output["SetupUrl"] != c.reply.SetupUrl || c.report.Evidence.Aws == nil || c.report.Evidence.Aws.ResourceSignature == "" || c.report.OnDemand == nil || *c.report.OnDemand {
		t.Fatal("missing signed report or review link", err)
	}
	e.RequestType = cfn.RequestDelete
	e.PhysicalResourceID = ref
	if id, out, err := p.handle(t.Context(), e); id != ref || out != nil || err != nil || c.calls != 1 {
		t.Fatal("delete touched team authority")
	}
	e.RequestType = cfn.RequestUpdate
	e.StackID = "other"
	if _, _, err := p.handle(t.Context(), e); err == nil || c.calls != 1 {
		t.Fatal("reported for a different stack")
	}
	e.StackID = p.installation.StackArn
	e.ResourceProperties["OnDemand"] = "true"
	if id, _, err := p.handle(t.Context(), e); err != nil || id != ref || c.report.OnDemand == nil || !*c.report.OnDemand {
		t.Fatal("activation update lost its installation or mode", err)
	}
	delete(e.ResourceProperties, "OnDemand")
	if _, _, err := p.handle(t.Context(), e); err == nil || c.calls != 2 {
		t.Fatal("missing mode reached control")
	}
	e.ResourceProperties["OnDemand"] = "false"
	c.reply.SetupUrl = "https://other.test/setup/" + ref
	if _, _, err := p.handle(t.Context(), e); err == nil {
		t.Fatal("accepted cross-origin review")
	}
	c.err = errors.New("private provider response")
	if _, _, err := p.handle(t.Context(), e); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("exposed provider details")
	}
}
