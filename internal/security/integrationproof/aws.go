package integrationproof

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/transport/microvm"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const awsDate = "20060102T150405Z"

var (
	ErrUnavailable   = errors.New("AWS could not confirm the integration")
	regionPattern    = regexp.MustCompile(config.AWSRegionPattern)
	accountPattern   = regexp.MustCompile(`^[0-9]{12}$`)
	keyPattern       = regexp.MustCompile(`^ASIA[A-Z0-9]{16}$`)
	roleIDPattern    = regexp.MustCompile(`^AROA[A-Z0-9]{17}$`)
	signaturePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	stackPattern     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,127}/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	taskPattern      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	revisionPattern  = regexp.MustCompile(`^[1-9][0-9]*$`)
	namePattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// control reconstructs each signed POST, including its body and header list.
// callers cannot choose a URL, AWS operation, redirect or additional headers.
type awsCall struct {
	service, target, body string
}

func identityCall() awsCall {
	return awsCall{service: "sts", body: "Action=GetCallerIdentity&Version=2011-06-15"}
}

func stackCall(stack string) awsCall {
	return awsCall{service: "cloudformation", body: "Action=DescribeStackResources&StackName=" + url.QueryEscape(stack) + "&Version=2010-05-15"}
}

func taskCalls(cluster, service, task string) (awsCall, awsCall) {
	tasks, _ := json.Marshal(map[string]any{"cluster": cluster, "tasks": []string{task}})
	services, _ := json.Marshal(map[string]any{"cluster": cluster, "services": []string{service}})
	return awsCall{"ecs", "AmazonEC2ContainerServiceV20141113.DescribeTasks", string(tasks)},
		awsCall{"ecs", "AmazonEC2ContainerServiceV20141113.DescribeServices", string(services)}
}

func (c awsCall) request(ctx context.Context, region, scope string) (*http.Request, error) {
	if len(region) > 32 || !regionPattern.MatchString(region) || !signaturePattern.MatchString(scope) {
		return nil, ErrProof
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.service+"."+region+".amazonaws.com/", strings.NewReader(c.body))
	if err != nil {
		return nil, ErrProof
	}
	req.Header.Set("X-Tnl-Integration", scope)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.target != "" {
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", c.target)
	}
	return req, nil
}

func (c awsCall) authorization(p *controlv1.AWSIntegrationProof, region, signature string) string {
	headers := "content-length;content-type;host;x-amz-date;x-amz-security-token;"
	if c.target != "" {
		headers += "x-amz-target;"
	}
	return "AWS4-HMAC-SHA256 Credential=" + p.AccessKeyId + "/" + p.Date[:8] + "/" + region + "/" + c.service +
		"/aws4_request, SignedHeaders=" + headers + "x-tnl-integration, Signature=" + signature
}

func signedEvidence(ctx context.Context, credentials aws.Credentials, region, scope string, now time.Time, extra ...awsCall) (controlv1.IntegrationEvidence, error) {
	p := &controlv1.AWSIntegrationProof{AccessKeyId: credentials.AccessKeyID, SessionToken: &credentials.SessionToken, Date: now.UTC().Format(awsDate)}
	if !keyPattern.MatchString(p.AccessKeyId) || credentials.SessionToken == "" || credentials.SecretAccessKey == "" {
		return controlv1.IntegrationEvidence{}, ErrProof
	}
	fields := []*string{&p.IdentitySignature, &p.ResourceSignature, &p.ServiceSignature}
	for i, c := range append([]awsCall{identityCall()}, extra...) {
		req, err := c.request(ctx, region, scope)
		if err != nil {
			return controlv1.IntegrationEvidence{}, err
		}
		err = v4.NewSigner().SignHTTP(ctx, credentials, req, fingerprint([]byte(c.body)), c.service, region, now)
		if err != nil {
			return controlv1.IntegrationEvidence{}, ErrProof
		}
		auth := req.Header.Get("Authorization")
		_, signature, ok := strings.Cut(auth, "Signature=")
		if !ok || !signaturePattern.MatchString(signature) || auth != c.authorization(p, region, signature) {
			return controlv1.IntegrationEvidence{}, ErrProof
		}
		*fields[i] = signature
	}
	return controlv1.IntegrationEvidence{Aws: p}, nil
}

func AWSInstallation(ctx context.Context, origin string, r controlv1.IntegrationInstallation, credentials aws.Credentials, now time.Time) (controlv1.IntegrationEvidence, error) {
	return signedEvidence(ctx, credentials, r.Spec.Region, installBinding(origin, r), now, stackCall(r.StackArn))
}

func AWSPublisher(ctx context.Context, origin string, r controlv1.IntegrationPublisherRequest, credentials aws.Credentials, region, cluster, service, task string, now time.Time) (controlv1.IntegrationEvidence, error) {
	scope := registrationBinding(origin, r)
	if r.ActivationId != "" {
		if cluster != "" || service != "" || task != "" {
			return controlv1.IntegrationEvidence{}, ErrProof
		}
		return signedEvidence(ctx, credentials, region, scope, now)
	}
	if !namePattern.MatchString(cluster) || !namePattern.MatchString(service) || !taskPattern.MatchString(task) {
		return controlv1.IntegrationEvidence{}, ErrProof
	}
	t, s := taskCalls(cluster, service, task)
	return signedEvidence(ctx, credentials, region, scope, now, t, s)
}

type AWSVerifier struct {
	Transport http.RoundTripper
}

type roleSession struct {
	Account, Arn, UserId string
}

func (v AWSVerifier) call(ctx context.Context, p *controlv1.AWSIntegrationProof, region, scope string, c awsCall, signature string) ([]byte, error) {
	if !signaturePattern.MatchString(signature) {
		return nil, ErrProof
	}
	req, err := c.request(ctx, region, scope)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Amz-Date", p.Date)
	req.Header.Set("X-Amz-Security-Token", *p.SessionToken)
	req.Header.Set("Authorization", c.authorization(p, region, signature))
	client := http.Client{Transport: v.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == 429 {
		return nil, ErrUnavailable
	}
	if resp.StatusCode != 200 {
		return nil, ErrProof
	}
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, ErrUnavailable
	}
	return b, nil
}

func (v AWSVerifier) identity(ctx context.Context, e controlv1.IntegrationEvidence, account, region, scope string, now time.Time) (roleSession, time.Time, error) {
	var response struct {
		Result roleSession `xml:"GetCallerIdentityResult"`
	}
	p := e.Aws
	if p == nil || e.HostAssertion != "" || e.HostKey != "" || !accountPattern.MatchString(account) ||
		!keyPattern.MatchString(p.AccessKeyId) || p.SessionToken == nil || *p.SessionToken == "" ||
		len(*p.SessionToken) > 16384 || strings.ContainsAny(*p.SessionToken, "\r\n") {
		return roleSession{}, time.Time{}, ErrProof
	}
	stamp, err := time.Parse(awsDate, p.Date)
	if err != nil || stamp.After(now) || now.Sub(stamp) >= time.Minute {
		return roleSession{}, time.Time{}, ErrProof
	}
	b, err := v.call(ctx, p, region, scope, identityCall(), p.IdentitySignature)
	if err != nil {
		return roleSession{}, time.Time{}, err
	}
	if xml.Unmarshal(b, &response) != nil || response.Result.Account != account {
		return roleSession{}, time.Time{}, ErrProof
	}
	return response.Result, stamp, nil
}

type stackResource struct {
	StackId, LogicalResourceId, PhysicalResourceId, ResourceType, ResourceStatus string
}

func (v AWSVerifier) VerifyInstallation(ctx context.Context, origin string, r controlv1.IntegrationInstallation, now time.Time) (Installation, error) {
	account, region := r.Spec.AccountId, r.Spec.Region
	stack, ok := strings.CutPrefix(r.StackArn, "arn:aws:cloudformation:"+region+":"+account+":stack/")
	if !ok || !stackPattern.MatchString(stack) || !roleIDPattern.MatchString(r.RuntimeRoleId) || r.Spec.Provider != "aws" ||
		!naming.ValidServiceName(r.Spec.Name) || (r.Spec.Compute != "microvm" && r.Spec.Compute != "ecs") ||
		r.Evidence.Aws == nil || r.Evidence.Aws.ServiceSignature != "" {
		return Installation{}, ErrProof
	}
	scope := installBinding(origin, r)
	identity, stamp, err := v.identity(ctx, r.Evidence, account, region, scope, now)
	if err != nil {
		return Installation{}, err
	}
	b, err := v.call(ctx, r.Evidence.Aws, region, scope, stackCall(r.StackArn), r.Evidence.Aws.ResourceSignature)
	if err != nil {
		return Installation{}, err
	}
	var reply struct {
		Resources []stackResource `xml:"DescribeStackResourcesResult>StackResources>member"`
	}
	if xml.Unmarshal(b, &reply) != nil {
		return Installation{}, ErrProof
	}
	resources := map[string]stackResource{}
	for _, res := range reply.Resources {
		if res.StackId != r.StackArn {
			return Installation{}, ErrProof
		}
		if res.ResourceStatus == "CREATE_COMPLETE" || res.ResourceStatus == "UPDATE_COMPLETE" {
			resources[res.LogicalResourceId] = res
		}
	}
	resource := func(id, kind string) string {
		if res := resources[id]; res.ResourceType == kind {
			return res.PhysicalResourceId
		}
		return ""
	}
	pairRole := resource("PairingRole", "AWS::IAM::Role")
	pairFunction := resource("Pairing", "AWS::Lambda::Function")
	runtime := resource("ExecutionRole", "AWS::IAM::Role")
	if !namePattern.MatchString(pairRole) || !namePattern.MatchString(pairFunction) || !namePattern.MatchString(runtime) ||
		pairRole == runtime || identity.Arn != "arn:aws:sts::"+account+":assumed-role/"+pairRole+"/"+pairFunction {
		return Installation{}, ErrProof
	}
	result := Installation{ResourceID: r.StackArn, RuntimeIdentity: "arn:aws:iam::" + account + ":role/" + runtime, RuntimeRoleID: r.RuntimeRoleId, VerifiedAt: stamp}
	if r.Spec.Compute == "microvm" {
		prefix := "arn:aws:lambda:" + region + ":" + account + ":"
		function := resource("Launcher", "AWS::Lambda::Function")
		result.ComputeResource = resource("Image", "AWS::Lambda::MicrovmImage")
		if !namePattern.MatchString(function) || !strings.HasPrefix(result.ComputeResource, prefix+"microvm-image:") {
			return Installation{}, ErrProof
		}
		result.LauncherARN = prefix + "function:" + function
	} else {
		// the stack creates one service named after its dedicated cluster.
		// pairing runs before task creation so the task can receive its reference.
		cluster := resource("Cluster", "AWS::ECS::Cluster")
		if !namePattern.MatchString(cluster) {
			return Installation{}, ErrProof
		}
		result.ComputeResource = "arn:aws:ecs:" + region + ":" + account + ":service/" + cluster + "/" + cluster
	}
	return result, nil
}

// the VM identity comes from the confirmed launch, never the guest. ECS
// identifies a task by its role session, then confirms its service revision.
type AWSRuntime struct {
	Account, Region, RoleARN, RoleID, Resource, MicroVMID, RegisteredComputeID string
}

func (v AWSVerifier) VerifyPublisher(ctx context.Context, origin string, r controlv1.IntegrationPublisherRequest, expected AWSRuntime, now time.Time) (string, time.Time, error) {
	scope := registrationBinding(origin, r)
	identity, stamp, err := v.identity(ctx, r.Evidence, expected.Account, expected.Region, scope, now)
	if err != nil {
		return "", time.Time{}, err
	}
	role, ok := strings.CutPrefix(expected.RoleARN, "arn:aws:iam::"+expected.Account+":role/")
	session, matched := strings.CutPrefix(identity.Arn, "arn:aws:sts::"+expected.Account+":assumed-role/"+role+"/")
	if !ok || !matched || !namePattern.MatchString(role) || !roleIDPattern.MatchString(expected.RoleID) ||
		identity.UserId != expected.RoleID+":"+session {
		return "", time.Time{}, ErrProof
	}
	p := r.Evidence.Aws
	if r.ActivationId != "" {
		// Lambda truncates the execution role session name at 64 bytes.
		if !microvm.ValidID(expected.MicroVMID) || session != ("Lambda-microvmsExecutor-" + expected.MicroVMID)[:64] ||
			p.ResourceSignature != "" || p.ServiceSignature != "" {
			return "", time.Time{}, ErrProof
		}
		return expected.MicroVMID, stamp, nil
	}
	if expected.MicroVMID != "" || !taskPattern.MatchString(session) {
		return "", time.Time{}, ErrProof
	}
	task, err := v.verifyTask(ctx, p, scope, expected, session)
	if err != nil {
		return "", time.Time{}, err
	}
	return task, stamp, nil
}

func (v AWSVerifier) verifyTask(ctx context.Context, p *controlv1.AWSIntegrationProof, scope string, expected AWSRuntime, session string) (string, error) {
	prefix := "arn:aws:ecs:" + expected.Region + ":" + expected.Account + ":"
	name, ok := strings.CutPrefix(expected.Resource, prefix+"service/")
	cluster, service, found := strings.Cut(name, "/")
	if !ok || !found || !namePattern.MatchString(cluster) || !namePattern.MatchString(service) {
		return "", ErrProof
	}
	taskARN := prefix + "task/" + cluster + "/" + session
	t, s := taskCalls(cluster, service, session)
	b, err := v.call(ctx, p, expected.Region, scope, t, p.ResourceSignature)
	if err != nil {
		return "", err
	}
	var tasks struct {
		Tasks []struct{ TaskArn, ClusterArn, Group, StartedBy, TaskDefinitionArn, LastStatus, DesiredStatus string }
	}
	if json.Unmarshal(b, &tasks) != nil || len(tasks.Tasks) != 1 {
		return "", ErrProof
	}
	task := tasks.Tasks[0]
	revision, family := strings.CutPrefix(task.TaskDefinitionArn, prefix+"task-definition/"+service+":")
	if task.TaskArn != taskARN || task.ClusterArn != prefix+"cluster/"+cluster || task.Group != "service:"+service ||
		!strings.HasPrefix(task.StartedBy, "ecs-svc/") || task.DesiredStatus != "RUNNING" || task.LastStatus != "RUNNING" ||
		!family || !revisionPattern.MatchString(revision) {
		return "", ErrProof
	}
	b, err = v.call(ctx, p, expected.Region, scope, s, p.ServiceSignature)
	if err != nil {
		return "", err
	}
	var services struct {
		Services []struct {
			ServiceArn, Status string
			Deployments        []struct{ ID, TaskDefinition string }
		}
	}
	if json.Unmarshal(b, &services) != nil || len(services.Services) != 1 || services.Services[0].ServiceArn != expected.Resource ||
		services.Services[0].Status != "ACTIVE" {
		return "", ErrProof
	}
	for _, deployment := range services.Services[0].Deployments {
		if deployment.ID == task.StartedBy && deployment.TaskDefinition == task.TaskDefinitionArn {
			return taskARN, nil
		}
	}
	// after early success ECS can omit a retiring revision. only the exact
	// previously verified key and still-running task can continue its lease.
	if expected.RegisteredComputeID == taskARN {
		return taskARN, nil
	}
	return "", ErrProof
}
