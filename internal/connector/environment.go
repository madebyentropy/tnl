package connector

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/client/project/workloadmanifest"
	"github.com/madebyentropy/tnl/internal/config"
	connectorruntime "github.com/madebyentropy/tnl/internal/connector/runtime"
	"github.com/madebyentropy/tnl/internal/connector/workload"
	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
)

// Environment uses the same private registry, selection gates and native owners
// as the other SDKs. a mounted job remains owned by the job, even on cancellation.
type Environment struct {
	ctx       context.Context
	cancel    context.CancelFunc
	selection connectorruntime.ProjectDeploymentSelection
	services  map[string]string
	local     LocalTargetResolver
	options   SDKOptions
	assertion func(context.Context) (string, error)
	handle    string
	borrowed  connectorruntime.Handle
	classical bool

	mu         sync.Mutex
	requests   sync.WaitGroup
	children   sync.WaitGroup
	terminate  chan struct{}
	closeOnce  sync.Once
	childError error
	closeError error
}

type EnvironmentOptions struct {
	Project, Directory, Binary, Token, Workload string
	Services                                    map[string]string
	Assertion                                   func(context.Context) (string, error)
	PathSelection                               pathselection.Mode
	AllowClassicalControlTLS                    bool
	Local                                       LocalTargetResolver
}

func (EnvironmentOptions) String() string   { return "private environment options" }
func (EnvironmentOptions) GoString() string { return "private environment options" }
func (*Environment) String() string         { return "private connector environment" }
func (*Environment) GoString() string       { return "private connector environment" }

func OpenEnvironment(ctx context.Context, name string, options EnvironmentOptions) (*Environment, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if !naming.ValidServiceName(name) || len(options.Services) == 0 {
		return nil, connectorruntime.ErrInvalid
	}
	for service, protocol := range options.Services {
		if !naming.ValidServiceName(service) || !config.ValidProtocol(protocol) {
			return nil, connectorruntime.ErrInvalid
		}
	}
	directory, err := filepath.Abs(options.Directory)
	if err != nil {
		return nil, err
	}
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, err
	}
	e := &Environment{
		selection: connectorruntime.ProjectDeploymentSelection{Project: options.Project, Name: name},
		services:  maps.Clone(options.Services), local: options.Local, classical: options.AllowClassicalControlTLS,
		terminate: make(chan struct{}),
	}
	e.options.Directory = directory
	if name != "local" {
		if err := e.remote(ctx, options); err != nil {
			return nil, err
		}
	}
	e.ctx, e.cancel = context.WithCancel(ctx)
	return e, nil
}

func (e *Environment) remote(ctx context.Context, options EnvironmentOptions) error {
	team, project, ok := strings.Cut(options.Project, "/")
	if !ok || team == "" || project == "" || strings.Contains(project, "/") {
		return connectorruntime.ErrInvalid
	}
	mode := options.PathSelection
	if mode == "" {
		mode = pathselection.Mode(os.Getenv("TNL_PATH_SELECTION"))
	}
	if mode != "" && !mode.Valid() {
		return connectorruntime.ErrInvalid
	}
	e.options.PathSelection = mode
	if options.Workload != "" || options.Assertion != nil {
		if options.Token != "" || !naming.ValidServiceName(options.Workload) {
			return connectorruntime.ErrInvalid
		}
	} else if options.Token == "" {
		if token, found := os.LookupEnv("TNL_TOKEN"); found {
			if token == "" {
				return connectorruntime.ErrInvalid
			}
			options.Token = token
		} else if path, found := os.LookupEnv("TNL_CONNECTION_HANDLE"); found {
			handle, err := connectorruntime.ReadHandle(path)
			if err != nil {
				return err
			}
			e.handle, e.borrowed = path, handle
			return nil
		}
	}
	if options.Token != "" {
		e.options.Deployment = &connectorruntime.DeploymentRequest{
			Project: options.Project, Name: e.selection.Name, Token: options.Token, Services: slices.Sorted(maps.Keys(e.services)),
		}
		project, _, err := connectionDeployment(e.options.ContextOptions)
		if err != nil {
			return err
		}
		for name, service := range project.Config.Services {
			if config.Protocol(service) != e.services[name] {
				return connectorruntime.ErrConfigurationConflict
			}
		}
	} else {
		e.assertion = options.Assertion
		runtime := workloadmanifest.Runtime{
			GitHubActions: os.Getenv("GITHUB_ACTIONS"), GitLabCI: os.Getenv("GITLAB_CI"),
			FlyAppName: os.Getenv("FLY_APP_NAME"), Vercel: os.Getenv("VERCEL"),
			CloudRunService: os.Getenv("K_SERVICE"), KubernetesServiceHost: os.Getenv("KUBERNETES_SERVICE_HOST"),
		}
		if name, found := os.LookupEnv("TNL_WORKLOAD"); found {
			if options.Workload != "" && name != options.Workload {
				return workloadmanifest.ErrRequired
			}
			runtime.Workload = &name
		} else if options.Workload != "" {
			runtime.Workload = &options.Workload
		}
		request := &connectorruntime.SDKWorkloadRequest{Runtime: runtime, Selection: &e.selection}
		if e.assertion != nil {
			request.Name, request.Callback = options.Workload, true
		}
		e.options.WorkloadSelection = request
	}
	binary, err := environmentBinary(ctx, options.Binary)
	if err != nil {
		return err
	}
	e.options.executable, e.options.join = binary, e.join
	e.options.ParentPID = os.Getpid()
	e.options.Registry, err = connectorruntime.NewDirectory(os.TempDir())
	return err
}

// older owners selected all registered services at startup, before seeing a
// publisher pin. require lazy selection before sending any credential.
func environmentBinary(ctx context.Context, binary string) (string, error) {
	if binary == "" {
		binary = "tnl"
	}
	file, err := exec.LookPath(binary)
	if err != nil {
		return "", err
	}
	file, err = filepath.Abs(file)
	if err == nil {
		file, err = filepath.EvalSymlinks(file)
	}
	if err != nil {
		return "", err
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, file, "--no-telemetry", "runtime", "connections", "capabilities")
	cmd.Env = ownerEnvironment()
	data, err := cmd.Output()
	var result struct {
		Schema       int      `json:"schema"`
		Capabilities []string `json:"capabilities"`
	}
	if err != nil || json.Unmarshal(data, &result) != nil || result.Schema != connectorruntime.Schema || !slices.Contains(result.Capabilities, "publisher") {
		return "", errors.Join(errors.New("install a compatible tnl binary with publisher selection"), err, context.Cause(bounded))
	}
	return file, nil
}

func (e *Environment) ValidateSelection(service, publisher string) error {
	_, found := e.services[service]
	_, err := (connectorruntime.Request{Service: service, Publisher: publisher}).ListenerKey()
	if err != nil || !found || e.selection.Name == "local" && publisher != "" {
		return connectorruntime.ErrInvalid
	}
	if publisher != "" && e.borrowed.Publisher != "" && publisher != e.borrowed.Publisher {
		return connectorruntime.ErrConfigurationConflict
	}
	return nil
}

// Connect always validates the captured protocol before handing back settings.
// the caller's context bounds preparation, not the returned listener's lifetime.
func (e *Environment) Connect(ctx context.Context, service, publisher string) (*LocalConnection, connectorruntime.Connection, error) {
	var empty connectorruntime.Connection
	if err := e.ValidateSelection(service, publisher); err != nil {
		return nil, empty, err
	}
	protocol := e.services[service]
	e.mu.Lock()
	if err := context.Cause(e.ctx); err != nil {
		e.mu.Unlock()
		return nil, empty, err
	}
	e.requests.Add(1)
	e.mu.Unlock()
	defer e.requests.Done()
	timeout := trafficlimits.ActivationTimeout
	if e.selection.Name == "local" {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(e.ctx, cancel)
	defer stop()
	if err := context.Cause(ctx); err != nil {
		return nil, empty, err
	}
	if e.selection.Name == "local" {
		local, err := ConnectLocal(ctx, e.options.Directory, service, protocol, e.local)
		if err != nil || ctx.Err() != nil || e.ctx.Err() != nil {
			return nil, empty, errors.Join(err, context.Cause(ctx), context.Cause(e.ctx))
		}
		return local, empty, nil
	}
	ctx = httpclient.WithClassicalControlTLS(ctx, e.classical)
	var prepared connectorruntime.Prepared
	var err error
	if e.handle != "" {
		req := connectorruntime.Request{Service: service, Publisher: publisher, Selection: &e.selection, PathSelection: e.options.PathSelection}
		prepared, err = connectorruntime.Snapshot(ctx, e.handle, "prepare", req, &e.borrowed)
	} else {
		options := e.options
		options.Service, options.Publisher = service, publisher
		var assertion string
		if options.WorkloadSelection != nil {
			assertion, err = e.workloadAssertion(ctx, &options, protocol)
			if err != nil {
				return nil, empty, err
			}
		}
		result, prepareErr := nativeSDKOperations().selectSDK(ctx, options, assertion)
		prepared, err = result.Prepared, prepareErr
	}
	if err != nil || ctx.Err() != nil || e.ctx.Err() != nil {
		return nil, empty, errors.Join(err, context.Cause(ctx), context.Cause(e.ctx))
	}
	if prepared.Connection.Protocol != protocol {
		return nil, empty, connectorruntime.ErrConfigurationConflict
	}
	return nil, prepared.Connection, nil
}

func (e *Environment) workloadAssertion(ctx context.Context, options *SDKOptions, protocol string) (string, error) {
	selected, source, err := selectSDKWorkload(options.Directory, options.Service, *options.WorkloadSelection)
	if err != nil {
		return "", err
	}
	if selected.Manifest.Services[options.Service] != protocol {
		return "", connectorruntime.ErrConfigurationConflict
	}
	options.WorkloadPolicy = selected.Policy
	if source == "callback" {
		return workload.AcquireAssertion(ctx, e.assertion)
	}
	tokenEnv := selected.Workload.Acquisition.TokenEnv
	options.Environment = &connectorruntime.SDKEnvironment{
		GitHubActions: options.WorkloadSelection.Runtime.GitHubActions, GitHubRequestURL: os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"),
		GitHubRequestToken: os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"), VercelTokenFile: os.Getenv("VERCEL_OIDC_TOKEN_FILE"),
		VercelToken: os.Getenv("VERCEL_OIDC_TOKEN"), TokenEnv: tokenEnv, TokenValue: os.Getenv(tokenEnv),
	}
	return "", nil
}

func (e *Environment) join(process *os.Process, done <-chan error) {
	e.children.Go(func() {
		var err error
		select {
		case err = <-done:
		case <-e.terminate:
			_ = process.Kill()
			err = <-done
		}
		if err != nil {
			e.mu.Lock()
			e.childError = errors.Join(e.childError, err)
			e.mu.Unlock()
		}
	})
}

func (e *Environment) Close() error {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.cancel()
		e.mu.Unlock()
		e.requests.Wait()
		if e.options.Registry == "" {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		stop := context.AfterFunc(cleanup, func() { close(e.terminate) })
		defer stop()
		operations := nativeSDKOperations()
		operations.stop = StopJoined
		err := operations.stopSDK(cleanup, e.options)
		if err != nil {
			cancel()
		}
		e.children.Wait()
		e.closeError = errors.Join(err, e.childError, os.RemoveAll(e.options.Registry))
	})
	return e.closeError
}
