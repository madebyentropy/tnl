package local

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	targetsyntax "github.com/madebyentropy/tnl/internal/policy/target"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherprotocol "github.com/madebyentropy/tnl/internal/publisher/localapi/protocol"
	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
)

type SDKSelection struct {
	Project, Environment, Integration, ControlURL string
}

type sdkPublisher struct {
	apps      *deployment.AppPublisher
	discovery deployment.ServerDiscovery
	ready     func(publisherprotocol.Endpoint) error
}

type sdkPublisherReady struct {
	Type        string                     `json:"type"`
	Publisher   string                     `json:"publisher_identity_id"`
	Environment string                     `json:"environment_id"`
	ControlURL  string                     `json:"control_url"`
	Endpoint    publisherprotocol.Endpoint `json:"endpoint"`
}

// ServeSDKPublisher owns one disposable publisher. the paired host supplies
// installation proof and certificate storage. stdin carries only parent EOF.
func ServeSDKPublisher(ctx context.Context, options Options, selection SDKSelection, input *os.File, output io.Writer) error {
	if input == nil || output == nil {
		return publisheridentity.ErrScope
	}
	parent, err := streamcopy.PollableStdio(input)
	if err != nil {
		return err
	}
	lifetime, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [1]byte
		_, _ = parent.Read(buf[:])
		stop()
	}()
	defer func() {
		stop()
		_ = parent.Close()
		<-done
	}()
	root := options.StateDir
	if root == "" {
		root, err = clientstate.DefaultDir()
		if err != nil {
			return err
		}
	}
	host, err := deployment.SelectHost(root, selection.Integration)
	if err != nil {
		return err
	}
	runtime, err := host.Runtime(lifetime, deployment.HostCertificates{})
	if err != nil {
		return err
	}
	server := runtime.Control.ControlURL()
	if selection.ControlURL != "" && selection.ControlURL != server {
		return publisheridentity.ErrScope
	}
	return runtime.ServeApps(lifetime, selection.Project, selection.Environment, func(ctx context.Context, apps *deployment.AppPublisher) (result error) {
		// use a private journal for this process. do not share a discovery
		// descriptor, app registrations or a keychain entry with another SDK.
		dir, err := publisherprotocol.RuntimeDir(root)
		if err != nil {
			return err
		}
		scratch, err := os.MkdirTemp(dir, "sdk-publisher-")
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, os.RemoveAll(scratch)) }()
		options.Publications, options.StateDir = true, scratch
		options.sdkPublisher = &sdkPublisher{apps: apps, discovery: runtime.Control, ready: func(endpoint publisherprotocol.Endpoint) error {
			return json.NewEncoder(output).Encode(sdkPublisherReady{"ready", apps.PublisherID, apps.EnvironmentID, server, endpoint})
		}}
		return Serve(ctx, options)
	})
}

func (a *appRuntime) prepareAssignedInvocation(ctx context.Context, r publisherprotocol.Invocation) (result deployment.AppService, err error) {
	owner := a.sdkPublisher
	if owner == nil || r.AssignedService == "" || r.Deployment != nil || r.ServerUrl != nil || r.Public != nil ||
		r.AccessMode != nil || r.Ip != nil || r.Limits != nil || r.RequirePostQuantum != nil {
		return result, publisheridentity.ErrScope
	}
	target, err := targetsyntax.ParseCanonicalTarget(r.Target)
	if err != nil {
		return result, err
	}
	result, err = owner.apps.Prepare(ctx, r.AssignedService)
	if err != nil {
		return result, err
	}
	service := result.Service
	if service.Endpoint == nil || !serviceendpoint.Valid("http", service.Endpoint.Hostname, service.Endpoint.Port, service.Endpoint.Public) {
		return result, publisheridentity.ErrScope
	}
	trust, err := publisheridentity.ServiceTrust(service)
	if err != nil {
		return result, err
	}
	if (target.Scheme == "https") != (trust != nil) {
		return result, publisheridentity.ErrScope
	}
	discovery, err := owner.discovery.Discovery(ctx)
	if err != nil {
		return result, err
	}
	result.Config.Target, result.Config.Discovery = target.Host, &discovery
	result.Config.BrowserLoginAvailable = new(discovery.BrowserLoginAvailable != nil && *discovery.BrowserLoginAvailable)
	return result, nil
}
