package main

import (
	"context"
	"os"
	"time"

	"github.com/madebyentropy/tnl/internal/buildinfo"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/policy/publisherprovenance"
	"github.com/madebyentropy/tnl/internal/publisher/demo"
	publisherdiscovery "github.com/madebyentropy/tnl/internal/publisher/target/discovery"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// existing supervisor jobs can finish the transition independently of the CLI.
func serveDeploymentPublisherWithDiscovery(ctx context.Context, job installedjobs.Job, profile *clientstate.Store, private publisherproof.PrivateKey, telemetry *clienttelemetry.Collector, observe func(int64, bool) error, provider publisherdiscovery.Provider, deadline func() time.Time, shutdown context.Context, demoConfig *demo.Options) error {
	deployment, err := publisherprovenance.ReadEnvironment(os.LookupEnv, job.DeploymentInstance, buildinfo.Version)
	if err != nil {
		return err
	}
	if provider == nil {
		provider = publisherdiscovery.AWS{}
	}
	return (installedjobs.DeploymentRunner{Demo: demoConfig, Telemetry: telemetry, Discovery: provider, Deployment: deployment, ShutdownDeadline: deadline, ShutdownContext: shutdown}).Serve(ctx, job, profile, private, observe)
}
