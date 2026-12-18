package invocation

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/madebyentropy/tnl/internal/client/auth"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	clientteam "github.com/madebyentropy/tnl/internal/client/team"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/naming"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/publisher/setup"
	targetplan "github.com/madebyentropy/tnl/internal/publisher/target"
	"github.com/madebyentropy/tnl/internal/security/targettrust"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// the signed-in caller selects the service. installation prepares a separate
// supervisor identity without copying the operator's session or signing key.
func PublishPrivate(ctx context.Context, flags ServiceOptions, output *ServicePresentation) (result error) {
	ctx, shutdownDeadline, _, joinShutdown := publicationShutdown(ctx)
	defer joinShutdown()
	project := projectConfiguration{Project: flags.Project, targetResolver: flags.Resolver}
	protocol, err := privatePublishProtocol(flags.Protocol)
	if err != nil {
		return err
	}
	if flags.Demo {
		return publisherCLIError("service publication requires a configured server")
	}
	if flags.System && !flags.Install || flags.ServiceName != "" && !flags.Install || flags.SystemStateDir != "" && !flags.Install || flags.ServerCAFile != "" && !flags.Install {
		return publisherCLIError("--system, --service-name, --system-state-dir, and --server-ca-file require --install")
	}
	if flags.Service != "" {
		definition := project.Config.Services[flags.Service]
		if config.Protocol(definition) != string(protocol) {
			return publisherCLIError("--protocol differs from the configured service")
		}
		if config.TargetType(definition) == "app" {
			return publisherCLIError("private publication requires an address, Docker, or Compose target")
		}
		resolved, err := targetplan.ResolveTarget(ctx, project.Project, flags.Service, flags.Resolver)
		if err != nil {
			return err
		}
		if resolved.Target == nil {
			return publisherCLIError("private target has not been discovered")
		}
		flags.Target = string(*resolved.Target)
	}
	target, err := targetplan.NormalizePrivateAddress(flags.Target, protocol)
	if err != nil {
		return err
	}
	trust, err := CaptureServiceTargetTrust(ctx, flags, protocol, target)
	if err != nil {
		return err
	}
	plan := targetplan.TargetPlan{Protocol: config.ProtocolName(protocol), Target: target, Trust: trust, Security: selectedTargetSecurity(flags.PublicOptions)}
	if err := targetplan.PreflightPrivate(ctx, plan); err != nil {
		return err
	}
	server, database, err := resolveServer(ctx, flags.StateDir, flags.ServerURL)
	if err != nil {
		return err
	}
	defer database.Close()
	profile, err := database.Server(ctx, server)
	if err != nil {
		return err
	}
	name := flags.Name
	if flags.Service != "" {
		name = config.ServiceName(flags.Service, project.Config.Services[flags.Service])
	}
	if !naming.ValidServiceName(name) {
		return publisherCLIError("select a configured service or pass --name NAME")
	}
	if err := auth.RequireSignInOutsideDemo(ctx, database, server, flags.AccessToken); err != nil {
		return err
	}
	authenticated, err := flags.Authenticate(ctx, database, server, flags.AccessToken)
	if err != nil {
		return err
	}
	currentIdentity, err := authenticated.Authority.IdentityContext(ctx)
	if err != nil {
		return err
	}
	team := flags.SelectedTeam
	if flags.Team != "" {
		team = flags.Team
	}
	session := clientteam.NewSession(nil, profile, authenticated, currentIdentity, clientteam.Options{SelectedTeam: team})
	selectedContext, err := session.CurrentWithDomains(ctx)
	if err != nil {
		return err
	}
	current := FromTeamContext(selectedContext)
	var service controlv1.Service
	if flags.Service != "" {
		service, err = installedLocalService(ctx, authenticated.Control, LocalService{Project: project.Project, Team: current, Name: flags.Service, Domain: flags.Domain, TargetResolver: flags.Resolver})
		if err != nil {
			return err
		}
	} else {
		services, err := authenticated.Control.ListServices(ctx, current.team.Id)
		if err != nil {
			return err
		}
		worktree := project.LocalWorktreeKey()
		label := project.Worktree.Label.FullLabel
		domain, err := selectedContext.ReadyDomain(flags.Domain)
		if err != nil {
			return err
		}
		for _, item := range services {
			if item.Name != name || item.Placement == nil || item.Placement.WorktreeKey == nil || *item.Placement.WorktreeKey != worktree || item.Endpoint == nil || item.DomainId == nil {
				continue
			}
			for _, savedDomain := range current.domains {
				if savedDomain.Id != *item.DomainId {
					continue
				}
				owner := naming.MemberNamespace(savedDomain.CanonicalDomain, savedDomain.Kind == "managed", current.membership.ManagedLabel, current.membership.MemberSlug)
				if selectedContext.Mode() == naming.ManagedURLModeGenerated {
					owner, _ = selectedContext.Namespace(savedDomain)
				}
				if strings.HasSuffix(item.Endpoint.Hostname, "."+owner) {
					if flags.Domain != "" && domain.Id != savedDomain.Id {
						return publisheridentity.ErrScope
					}
					service, err = authenticated.Control.GetService(ctx, item.Id)
					if err != nil {
						return err
					}
				}
			}
		}
		if service.Id == "" {
			key, err := randomIdempotencyKey()
			if err != nil {
				return err
			}
			placement := &controlv1.ServicePlacement{DomainId: &domain.Id, WorktreeKey: &worktree}
			if label != "" {
				placement.WorktreeLabel = &label
			}
			service, err = authenticated.Control.CreateServiceAt(ctx, current.team.Id, name, key, placement,
				controlv1.ServiceMetadata{Protocol: protocol, TargetTls: publisheridentity.ServiceTargetTLS(trust), TargetSecurity: publisheridentity.TargetSecurityDeclaration(selectedTargetSecurity(flags.PublicOptions)), TrustRevision: 1}, nil)
			if err != nil {
				return err
			}
		}
	}
	if !service.Enabled || flags.Service == "" && service.Name != name || service.TeamId != current.team.Id {
		return publisheridentity.ErrScope
	}
	if err := publisheridentity.MatchServiceDeclaration(service, string(protocol), trust); err != nil {
		return failure.Wrap("match service declaration", failure.ServerConflict, errors.Join(err, errors.New("saved service protocol or TLS trust differs from the configured service")))
	}
	if err := validateProfileService(service); err != nil {
		return failure.Wrap("read service endpoint", failure.ServerResponseInvalid, err)
	}
	security := publisheridentity.TargetSecurity(service.TargetSecurity)
	if applyTargetSecurity(flags.PublicOptions, security) != security {
		return failure.Wrap("select target security", failure.PublisherGrantMismatch, errors.New("target security differs from the saved service; update it with a manager sign-in"))
	}
	if flags.Service != "" {
		effective, err := project.EffectiveService(flags.Service)
		if err != nil {
			return err
		}
		traffic, err := config.ResolveTrafficSelection(effective.Traffic)
		if err != nil {
			return err
		}
		if flags.Traffic == nil {
			flags.Traffic = traffic
		}
	}
	if flags.RequirePostQuantum != nil && *flags.RequirePostQuantum != service.RequirePostQuantum {
		return installedjobs.ErrScope
	}
	if err := targetplan.PreflightPrivate(ctx, targetplan.TargetPlan{Protocol: config.ProtocolName(protocol), Target: target, Trust: trust, Security: security}); err != nil {
		return err
	}
	job := installedjobs.Job{TelemetryDisabled: flags.TelemetryDisabled, Name: name,
		Target: target, Protocol: config.ProtocolName(protocol), Trust: trust, TargetSecurity: security,
		StreamCapacity: flags.StreamCapacity, Traffic: flags.Traffic}
	job.PreferredRegions = flags.PreferredRegions
	job.PathSelection = flags.PathSelection
	if flags.Service != "" {
		job.Project, job.ProjectService = &project.Project, flags.Service
		effective, err := project.EffectiveService(flags.Service)
		if err != nil {
			return err
		}
		if effective.HTTP != nil && effective.HTTP.Readiness != nil {
			job.ReadinessPath = effective.HTTP.Readiness.Path
		}
	}
	if flags.Install {
		if flags.ServiceName != "" {
			job.Name = flags.ServiceName
		}
		return setup.InstallPublication(ctx, setup.Publication{Database: database, Server: server, Service: service, Control: authenticated.Control, Options: flags.Installation, Job: job, ServerCAFile: flags.ServerCAFile}, output.Installation)
	}
	native, identity, err := publisheridentity.EnsureServiceOwner(ctx, profile, authenticated.Control, authenticated.Authority, service)
	if err != nil {
		return err
	}
	native, err = native.WithTraffic(flags.Traffic)
	if err != nil {
		return err
	}
	approved, err := native.SavedService(ctx)
	if err != nil {
		return err
	}
	if err := validateProfileService(approved); err != nil {
		return failure.Wrap("read service endpoint", failure.ServerResponseInvalid, err)
	}
	if approved.Id != service.Id || approved.TeamId != service.TeamId || approved.TrustRevision != service.TrustRevision ||
		publisheridentity.TargetSecurity(approved.TargetSecurity) != security || approved.RequirePostQuantum != service.RequirePostQuantum {
		return publisheridentity.ErrScope
	}
	if err := publisheridentity.MatchServiceDeclaration(approved, string(protocol), trust); err != nil {
		return err
	}
	root := flags.ProjectRoot
	if root == "" {
		root, err = currentProjectRoot(ctx)
		if err != nil {
			return err
		}
	}
	tunnel, err := database.BeginTunnel(ctx, clientstate.BeginTunnelOptions{Command: clientstate.TunnelCommandPublish,
		Server: server, Project: root, Service: flags.Service, Target: target, ServiceProtocol: approved.Protocol, ServiceID: approved.Id})
	if err != nil {
		return err
	}
	ctx = tunnel.Context()
	defer func() {
		finish, cancel := context.WithDeadline(context.WithoutCancel(ctx), shutdownDeadline())
		defer cancel()
		result = errors.Join(result, tunnel.Finish(finish, result))
	}()
	presentation := servicePresentation(output, approved, target)
	if err := presentation.starting(tunnel.ID(), target); err != nil {
		return err
	}
	settings := flags.Inspection
	if flags.InspectionMode != "" {
		settings = config.MergeInspection(settings, &config.Inspection{Mode: &flags.InspectionMode})
	}
	policy, err := config.ResolveInspection(settings, string(protocol))
	if err != nil {
		return err
	}
	recorder, err := NewInspectionRecorder(ctx, tunnel, root, flags.Service, config.InspectionMode(policy.Mode), settings)
	if err != nil {
		return err
	}
	defer func() {
		finish, cancel := context.WithDeadline(context.WithoutCancel(ctx), shutdownDeadline())
		defer cancel()
		result = errors.Join(result, recorder.Close(finish))
	}()
	cfg := publisherservice.RunConfig{Telemetry: flags.Telemetry, Control: native, State: profile, Access: native.Access,
		PublisherIdentityID: identity.ClientId, PublisherGrantID: identity.GrantId, PublisherKeyID: identity.KeyId,
		ServiceID: approved.Id, Target: target, Metadata: publisheridentity.ServiceMetadata(approved), StreamCapacity: job.StreamCapacity,
		PreferredRegions: job.PreferredRegions, InspectionMode: policy.Mode, ObserveSummary: SummaryObservation(recorder),
		PathSelection: job.PathSelection,
		ProjectRoot:   root, ProjectService: flags.Service}
	cfg.ShutdownDeadline = shutdownDeadline
	if flags.TelemetryDisabled {
		cfg.Telemetry = nil
	}
	return RunServiceCLI(ctx, tunnel, approved, cfg, presentation, func(ctx context.Context, cfg publisherservice.RunConfig) error {
		return targetplan.PublishPrivate(ctx, job.TargetPlan(), cfg)
	})
}

func CaptureServiceTargetTrust(ctx context.Context, flags ServiceOptions, protocol controlv1.ServiceProtocol, target string) (*targettrust.Snapshot, error) {
	if flags.Service != "" {
		return flags.Project.CaptureServiceTrust(ctx, flags.Service, target)
	}
	if !(flags.TargetTLS != nil && *flags.TargetTLS || flags.TargetCAFile != "" || flags.TargetTLSName != "") {
		return nil, nil
	}
	setting := config.TrustSource{CA: "system"}
	if flags.TargetTLSName != "" {
		setting.Hostname = &flags.TargetTLSName
	}
	root := flags.ProjectRoot
	if flags.TargetCAFile != "" {
		setting.CA = flags.TargetCAFile
		if filepath.IsAbs(setting.CA) {
			root, setting.CA = filepath.Dir(setting.CA), filepath.Base(setting.CA)
		}
	}
	address, close, err := targetplan.ServiceTarget(ctx, targetplan.TargetPlan{Protocol: config.ProtocolName(protocol), Target: target})
	if err != nil {
		return nil, err
	}
	close()
	trust, err := targettrust.NewCache(nil).Capture(ctx, root, address, setting)
	return &trust, err
}
