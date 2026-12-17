//go:build !js || !wasm

package integrationproof

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const (
	testOrigin = "https://control.example.test"
	testRoleID = "AROA0123456789ABCDEFG"
	testStack  = "arn:aws:cloudformation:us-west-2:123456789012:stack/shared/00000000-1234-5678-9012-123456789abc"
	testTask   = "0123456789abcdef0123456789abcdef"
	testVM     = "microvm-01234567-89ab-cdef-0123-456789abcdef"
	ecsPrefix  = "arn:aws:ecs:us-west-2:123456789012:"
)

type provider struct {
	t                                *testing.T
	now                              time.Time
	credentials                      aws.Credentials
	role, session, group, deployment string
	calls                            int
}

func newProvider(t *testing.T) *provider {
	return &provider{t: t, now: time.Now().UTC().Truncate(time.Second),
		credentials: aws.Credentials{AccessKeyID: "ASIA0123456789ABCDEF", SecretAccessKey: "fixture", SessionToken: "fixture"},
		role:        "publisher", session: testTask, group: "service:shared", deployment: "ecs-svc/123"}
}

// verify the actual reconstructed request, including its body, with the SDK.
// an altered audience, proof scope or task must fail at this boundary.
func (p *provider) RoundTrip(r *http.Request) (*http.Response, error) {
	p.calls++
	defer r.Body.Close()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	service, _, _ := strings.Cut(r.URL.Host, ".")
	if r.URL.String() != "https://"+service+".us-west-2.amazonaws.com/" || r.Method != "POST" {
		p.t.Error("unexpected provider endpoint")
	}
	signed := r.Clone(r.Context())
	signed.Header.Del("Authorization")
	if err := v4.NewSigner().SignHTTP(r.Context(), p.credentials, signed, fingerprint(raw), service, "us-west-2", p.now); err != nil {
		return nil, err
	}
	reply := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
	}
	if signed.Header.Get("Authorization") != r.Header.Get("Authorization") || r.Header.Get("X-Amz-Security-Token") != p.credentials.SessionToken {
		return reply(403, ""), nil
	}
	switch service {
	case "sts":
		return reply(200, fmt.Sprintf(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:sts::123456789012:assumed-role/%s/%s</Arn><UserId>%s:%s</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`, p.role, p.session, testRoleID, p.session)), nil
	case "cloudformation":
		rows := ""
		for _, row := range [][3]string{{"PairingRole", "IAM::Role", "pair"}, {"Pairing", "Lambda::Function", "pair-function"}, {"ExecutionRole", "IAM::Role", "publisher"}, {"Cluster", "ECS::Cluster", "shared"}} {
			rows += fmt.Sprintf(`<member><StackId>%s</StackId><ResourceStatus>CREATE_COMPLETE</ResourceStatus><LogicalResourceId>%s</LogicalResourceId><ResourceType>AWS::%s</ResourceType><PhysicalResourceId>%s</PhysicalResourceId></member>`, testStack, row[0], row[1], row[2])
		}
		return reply(200, "<DescribeStackResourcesResponse><DescribeStackResourcesResult><StackResources>"+rows+"</StackResources></DescribeStackResourcesResult></DescribeStackResourcesResponse>"), nil
	case "ecs":
		switch r.Header.Get("X-Amz-Target") {
		case "AmazonEC2ContainerServiceV20141113.DescribeTasks":
			return reply(200, fmt.Sprintf(`{"tasks":[{"taskArn":"%stask/shared/%s","clusterArn":"%scluster/shared","startedBy":"ecs-svc/123","taskDefinitionArn":"%stask-definition/shared:1","group":%q,"lastStatus":"RUNNING","desiredStatus":"RUNNING"}]}`, ecsPrefix, testTask, ecsPrefix, ecsPrefix, p.group)), nil
		case "AmazonEC2ContainerServiceV20141113.DescribeServices":
			return reply(200, fmt.Sprintf(`{"services":[{"serviceArn":"%sservice/shared/shared","status":"ACTIVE","deployments":[{"id":%q,"taskDefinition":"%stask-definition/shared:1"}]}]}`, ecsPrefix, p.deployment, ecsPrefix)), nil
		}
	}
	return reply(400, ""), nil
}

func TestStackProofRequiresPairingSession(t *testing.T) {
	p := newProvider(t)
	v := AWSVerifier{Transport: p}
	ctx := t.Context()
	r := controlv1.IntegrationInstallation{Team: "acme", Spec: controlv1.IntegrationSpec{Provider: "aws", Compute: "ecs", AccountId: "123456789012", Region: "us-west-2", Name: "office"}, StackArn: testStack, RuntimeRoleId: testRoleID}
	var err error
	r.Evidence, err = AWSInstallation(ctx, testOrigin, r, p.credentials, p.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.VerifyInstallation(ctx, testOrigin, r, p.now); !errors.Is(err, ErrProof) {
		t.Fatal("runtime role claimed installation", err)
	}
	p.role, p.session = "pair", "pair-function"
	verified, err := v.VerifyInstallation(ctx, testOrigin, r, p.now)
	if err != nil || verified.ResourceID != testStack || verified.ComputeResource != ecsPrefix+"service/shared/shared" || verified.RuntimeIdentity != "arn:aws:iam::123456789012:role/publisher" {
		t.Fatal("verified stack", err)
	}
	r.Team = "other"
	if _, err = v.VerifyInstallation(ctx, testOrigin, r, p.now); !errors.Is(err, ErrProof) {
		t.Fatal("changed team", err)
	}
	r.Team = "acme"
	for _, change := range []func(*controlv1.IntegrationInstallation){
		func(r *controlv1.IntegrationInstallation) { r.Spec.AccountId = "987654321098" },
		func(r *controlv1.IntegrationInstallation) {
			r.StackArn = strings.Replace(testStack, "shared", "other", 1)
		},
		func(r *controlv1.IntegrationInstallation) { r.RuntimeRoleId = "AROA0123456789ABCDEFX" },
		func(r *controlv1.IntegrationInstallation) { r.Spec.Compute = "microvm" },
	} {
		other := r
		change(&other)
		if _, err := v.VerifyInstallation(ctx, testOrigin, other, p.now); !errors.Is(err, ErrProof) {
			t.Fatal("accepted changed stack proof", err)
		}
	}
	count := p.calls
	r.Spec.Region = "us-west-2/elsewhere"
	if _, err = v.VerifyInstallation(ctx, testOrigin, r, p.now); !errors.Is(err, ErrProof) || p.calls != count {
		t.Fatal("invalid provider origin reached transport")
	}
}

func TestPublisherProofBindsTaskAndActivation(t *testing.T) {
	p := newProvider(t)
	v := AWSVerifier{Transport: p}
	ctx := t.Context()
	_, key, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	expected := AWSRuntime{Account: "123456789012", Region: "us-west-2", RoleARN: "arn:aws:iam::123456789012:role/publisher", RoleID: testRoleID, Resource: ecsPrefix + "service/shared/shared"}
	r, err := Registration(testOrigin, "setup_0123456789abcdefghijkl", "", nil, key, p.now)
	if err != nil {
		t.Fatal(err)
	}
	r.Evidence, err = AWSPublisher(ctx, testOrigin, r, p.credentials, "us-west-2", "shared", "shared", testTask, p.now)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		got, stamp, err := v.VerifyPublisher(ctx, testOrigin, r, expected, p.now)
		if want == "" {
			if !errors.Is(err, ErrProof) {
				t.Fatal("accepted unrelated task or proof", err)
			}
		} else if err != nil || got != want || !stamp.Equal(p.now) {
			t.Fatal("wrong compute identity", got, err)
		}
	}
	const arn = ecsPrefix + "task/shared/" + testTask
	check(arn)
	if _, _, err := v.VerifyPublisher(ctx, "https://another.test", r, expected, p.now); !errors.Is(err, ErrProof) {
		t.Fatal("different control accepted proof")
	}
	if _, _, err := v.VerifyPublisher(ctx, testOrigin, r, expected, p.now.Add(time.Minute)); !errors.Is(err, ErrProof) {
		t.Fatal("expired proof accepted")
	}
	expected.RoleID = "AROA0123456789ABCDEFX"
	check("")
	expected.RoleID = testRoleID
	p.deployment = "ecs-svc/456"
	check("")
	expected.RegisteredComputeID = arn
	check(arn)
	p.group = "service:unrelated"
	check("")
	p.session = "Lambda-microvmsExecutor-microvm-01234567-89ab-cdef-0123-456789ab"
	expected.MicroVMID = testVM
	r.ActivationId = "act_0123456789abcdefghijkl"
	r.Evidence, err = AWSPublisher(ctx, testOrigin, r, p.credentials, "us-west-2", "", "", "", p.now)
	if err != nil {
		t.Fatal(err)
	}
	check(testVM)
	expected.MicroVMID = "microvm-11234567-89ab-cdef-0123-456789abcdef"
	check("")
	expected.MicroVMID = testVM
	r.ActivationId = "act_0123456789abcdefghijkm"
	check("")
}

type failedProvider func(*http.Request) (*http.Response, error)

func (p failedProvider) RoundTrip(r *http.Request) (*http.Response, error) { return p(r) }

func TestProviderFailureClassification(t *testing.T) {
	p := newProvider(t)
	r := controlv1.IntegrationInstallation{Team: "acme", Spec: controlv1.IntegrationSpec{Provider: "aws", Compute: "ecs", Name: "shared", Region: "us-west-2", AccountId: "123456789012"}, StackArn: testStack, RuntimeRoleId: testRoleID}
	var err error
	r.Evidence, err = AWSInstallation(t.Context(), testOrigin, r, p.credentials, p.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"redirect", 307, "", ErrProof},
		{"busy", 429, "", ErrUnavailable},
		{"transient", 503, "", ErrUnavailable},
		{"invalid reply", 200, "<", ErrProof},
		{"oversized", 200, strings.Repeat("a", 256<<10+1), ErrUnavailable},
		{"wrong account", 200, "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>987654321098</Account></GetCallerIdentityResult></GetCallerIdentityResponse>", ErrProof},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			v := AWSVerifier{Transport: failedProvider(func(req *http.Request) (*http.Response, error) {
				calls++
				defer req.Body.Close()
				return &http.Response{StatusCode: test.status, Header: http.Header{"Location": {"https://other.test/"}}, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			})}
			if _, err := v.VerifyInstallation(t.Context(), testOrigin, r, p.now); !errors.Is(err, test.want) || calls != 1 {
				t.Fatal("unverified AWS response", calls, err)
			}
		})
	}
}
