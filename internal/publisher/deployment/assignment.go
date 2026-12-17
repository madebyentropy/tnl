//go:build !js || !wasm

package deployment

import (
	"context"
	"errors"
	"slices"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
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

func (AssignmentPublisher) String() string   { return "deployment publications" }
func (AssignmentPublisher) GoString() string { return "deployment publications" }

func (p AssignmentPublisher) Publish(ctx context.Context, assignment controlv1.DeploymentPublisherServiceAssignment, health func(bool), deadline func() time.Time) error {
	if p.Member.DeploymentId == "" || p.Member.DeploymentName == "" || p.Member.DeploymentName == "local" {
		return ErrAssignment
	}
	return p.publish(ctx, assignment, health, publisherservice.RunConfig{State: p.State, ShutdownDeadline: deadline, ShutdownContext: p.ShutdownContext}, nil)
}

func (p AssignmentPublisher) publish(ctx context.Context, assignment controlv1.DeploymentPublisherServiceAssignment, health func(bool), run publisherservice.RunConfig, native *publisheridentity.Native) error {
	if assignment.Configuration.Protocol == nil || !assignment.Configuration.Protocol.Valid() || assignment.Configuration.Target == "app" || assignment.TrustRevision < 1 {
		return ErrAssignment
	}
	discover := func() error {
		if p.ServerDiscovery == nil {
			return ErrAssignment
		}
		server, err := p.ServerDiscovery.Discovery(ctx)
		if err == nil {
			run.Discovery = &server
		}
		return err
	}
	if *assignment.Configuration.Protocol == controlv1.ServiceProtocolHTTP && assignment.Configuration.Public != nil && *assignment.Configuration.Public {
		if err := discover(); err != nil {
			return err
		}
	}
	var err error
	if native == nil {
		identity := authorityv1.PublisherEnrollmentResult{ClientId: p.Member.PublisherIdentityId, KeyId: p.Member.KeyId, TeamId: p.Member.TeamId, GrantId: assignment.GrantId, Kind: authorityv1.Service, ServiceId: &assignment.ServiceId}
		native, err = publisheridentity.NewNative(p.Control, p.Authority, identity, p.Private)
		if err != nil {
			return err
		}
	}
	native, err = native.WithTraffic(assignmentTraffic(assignment))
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
	// assignments omit public endpoint settings. use the saved service to
	// decide whether to discover browser sign-in and public ingress.
	if run.Discovery == nil && service.Protocol == controlv1.ServiceProtocolHTTP && service.Endpoint != nil && service.Endpoint.Public {
		if err := discover(); err != nil {
			return err
		}
	}
	if health != nil {
		defer health(false)
	}
	run.Telemetry, run.Control, run.Access = p.Telemetry, native, native.Access
	run.PublisherIdentityID, run.PublisherGrantID, run.PublisherKeyID = native.PublisherIdentityID(), native.PublisherGrantID(), native.PublisherKeyID()
	run.ServiceID, run.Metadata = service.Id, publisheridentity.ServiceMetadata(service)
	if health != nil {
		run.ObserveReadiness = func(status publisherservice.RunStatus) { health(status.Ready) }
	}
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

type IntegrationRuntime struct {
	IntegrationProcess
	host *Host
	Demo *demo.Options
}

func (r IntegrationRuntime) ServeApps(ctx context.Context, project, environment string, serve func(context.Context, *AppPublisher) error) (result error) {
	if r.host == nil || r.Demo != nil {
		return ErrAssignment
	}
	process, err := r.host.track(ctx, &r)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, process.close()) }()
	return r.IntegrationProcess.ServeApps(ctx, project, environment, serve)
}

// Serve composes socket targets and their native discovery and host state.
func (r IntegrationRuntime) Serve(ctx context.Context) (result error) {
	if r.host != nil {
		process, err := r.host.track(ctx, &r)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, process.close()) }()
	}
	resolver, err := publisherdiscovery.New(nil, publisherdiscovery.Options{})
	if err != nil {
		return err
	}
	defer resolver.Close()
	p := AssignmentPublisher{ServerDiscovery: r.Control, Discovery: resolver, Demo: r.Demo}
	if r.Demo != nil {
		// the demo toolbar keeps its feedback in host state. service TLS
		// still uses the assignment's certificate store.
		if r.host == nil {
			return ErrAssignment
		}
		db, err := clientstate.Open(ctx, r.host.StateDir)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, db.Close()) }()
		p.State, err = db.Server(ctx, r.Control.ControlURL())
		if err != nil {
			return err
		}
	}
	return r.serve(ctx, func(ctx context.Context, a controlv1.DeploymentPublisherServiceAssignment, run publisherservice.RunConfig, native *publisheridentity.Native) error {
		if p.State != nil {
			run.State = p.State
		}
		return p.publish(ctx, a, nil, run, native)
	})
}
