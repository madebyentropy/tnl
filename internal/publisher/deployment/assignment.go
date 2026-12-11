//go:build !js || !wasm

package deployment

import (
	"context"
	"slices"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/publisher/demo"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	targetplan "github.com/madebyentropy/tnl/internal/publisher/target"
	publisherdiscovery "github.com/madebyentropy/tnl/internal/publisher/target/discovery"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/security/targettrust"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// AssignmentPublisher publishes an authenticated deployment service assignment using
// its exact grant, target, and trust revision. the surrounding deployment runtime owns
// cancellation and joins; its shared discovery resolver outlives every worker.
// installed jobs and foreground callers compose this operation without giving it
// a registry or transferring their process lifetime to it.
type AssignmentPublisher struct {
	Demo            *demo.Options
	Telemetry       *clienttelemetry.Collector
	Member          controlv1.DeploymentPublisherIdentity
	Private         publisherproof.PrivateKey
	State           *clientstate.Store
	Control         publisheridentity.NativeControl
	Authority       publisheridentity.AssertionExchanger
	Discovery       *publisherdiscovery.Resolver
	ServerDiscovery ServerDiscovery
	ShutdownContext context.Context
	PathSelection   pathselection.Mode
}

type ServerDiscovery interface {
	Discovery(context.Context) (controlv1.ControlDiscovery, error)
}

func (AssignmentPublisher) String() string   { return "deployment publications" }
func (AssignmentPublisher) GoString() string { return "deployment publications" }

func (p AssignmentPublisher) Publish(ctx context.Context, assignment controlv1.DeploymentPublisherServiceAssignment, health func(bool), deadline func() time.Time) error {
	if assignment.Configuration.Protocol == nil || !assignment.Configuration.Protocol.Valid() || assignment.Configuration.Target == "app" || assignment.TrustRevision < 1 || p.Member.DeploymentId == "" || p.Member.DeploymentName == "" || p.Member.DeploymentName == "local" {
		return ErrAssignment
	}
	var browserLogin *bool
	var discovery *controlv1.ControlDiscovery
	if *assignment.Configuration.Protocol == controlv1.ServiceProtocolHTTP && assignment.Configuration.Public != nil && *assignment.Configuration.Public {
		if p.ServerDiscovery == nil {
			return ErrAssignment
		}
		server, err := p.ServerDiscovery.Discovery(ctx)
		if err != nil {
			return err
		}
		browserLogin = new(server.BrowserLoginAvailable != nil && *server.BrowserLoginAvailable)
		discovery = &server
	}
	identity := authorityv1.PublisherEnrollmentResult{ClientId: p.Member.PublisherIdentityId, KeyId: p.Member.KeyId, TeamId: p.Member.TeamId, GrantId: assignment.GrantId, Kind: authorityv1.Service, ServiceId: &assignment.ServiceId}
	native, err := publisheridentity.NewNative(p.Control, p.Authority, identity, p.Private)
	if err != nil {
		return err
	}
	var traffic *trafficlimits.Selection
	if selected := assignment.Configuration.Traffic; selected != nil {
		traffic = &trafficlimits.Selection{
			Connections: selected.Connections, Rate: selected.Rate, RatePer: selected.RatePer, Burst: selected.Burst,
			UploadBytes: selected.UploadBytes, DownloadBytes: selected.DownloadBytes,
			TotalConnections: selected.TotalConnections, TotalUploadBytes: selected.TotalUploadBytes, TotalDownloadBytes: selected.TotalDownloadBytes,
		}
	}
	native, err = native.WithTraffic(traffic)
	if err != nil {
		return err
	}
	service, err := native.SavedService(ctx)
	if err != nil {
		return err
	}
	if service.Id != assignment.ServiceId || service.TrustRevision != assignment.TrustRevision || service.Protocol != *assignment.Configuration.Protocol ||
		publisheridentity.TargetSecurity(service.TargetSecurity) != publisheridentity.TargetSecurity(assignment.Configuration.TargetSecurity) {
		return ErrAssignment
	}
	if health != nil {
		defer health(false)
	}
	run := publisherservice.RunConfig{Telemetry: p.Telemetry, Control: native, State: p.State, Access: native.Access, PublisherIdentityID: identity.ClientId, PublisherGrantID: identity.GrantId, PublisherKeyID: identity.KeyId, ServiceID: service.Id, ShutdownDeadline: deadline, ShutdownContext: p.ShutdownContext, Metadata: publisheridentity.ServiceMetadata(service), BrowserLoginAvailable: browserLogin, ObserveReadiness: func(status publisherservice.RunStatus) {
		if health != nil {
			health(status.Ready)
		}
	}}
	run.Discovery = discovery
	run.PathSelection = p.PathSelection
	if p.Demo != nil {
		if service.Protocol != controlv1.ServiceProtocolHTTP || service.TargetTls != nil || assignment.Configuration.TargetTls != nil || assignment.Configuration.TargetDiscovery != nil {
			return ErrAssignment
		}
		app := demo.New(*p.Demo)
		app.SetControlURL(native.ControlURL())
		run.Handler = app
		publisherservice.ConfigureDemo(&run, app)
		run.Prepared = func(ready controlv1.ServiceRunPreparation) error {
			app.SetPublicURL("https://" + ready.Hostname)
			return nil
		}
		if assignment.PreferredRegions != nil {
			run.PreferredRegions = slices.Clone(*assignment.PreferredRegions)
		}
		return publisherservice.Publish(ctx, run)
	}
	if assignment.PreferredRegions != nil {
		run.PreferredRegions = slices.Clone(*assignment.PreferredRegions)
	}
	if assignment.Configuration.TargetDiscovery != nil {
		// service carries approved protocol/trust revision, not a second
		// selector. the exact authenticated assignment owns the cloud descriptor.
		if service.TargetTls != nil {
			return ErrAssignment
		}
		request, err := AssignmentDiscovery(assignment.Configuration)
		if err != nil {
			return err
		}
		return PublishCloudAssignment(ctx, p.Discovery, request, run)
	}
	plan := targetplan.TargetPlan{Protocol: config.ProtocolName(service.Protocol), Target: assignment.Configuration.Target,
		Security: publisheridentity.TargetSecurity(assignment.Configuration.TargetSecurity)}
	if trust := assignment.Configuration.TargetTls; trust != nil {
		snapshot := targettrust.Declaration{Hostname: trust.Hostname, Digest: trust.Digest}
		if trust.CaPem != nil {
			snapshot.CAPEM = []byte(*trust.CaPem)
		}
		plan.Trust, err = snapshot.Snapshot()
		if err != nil {
			return err
		}
	}
	if err := publisheridentity.MatchServiceDeclaration(service, string(plan.Protocol), plan.Trust); err != nil {
		return err
	}
	run.Target = plan.Target
	return targetplan.PublishPrivate(ctx, plan, run)
}
