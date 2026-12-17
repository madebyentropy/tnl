package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/spf13/cobra"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/project/resolve"
	"github.com/madebyentropy/tnl/internal/clioutput"
	connectorruntime "github.com/madebyentropy/tnl/internal/connector/runtime"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/publisher/target"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type environmentChangeCommand struct {
	scopedTeamFlags `embed:""`
	Environment     string           `arg:"" name:"environment" help:"Environment name from the project configuration."`
	Output          statusOutputMode `name:"output" enum:"human,json" default:"human"`
}

type environmentDiffCommand struct {
	environmentChangeCommand `embed:""`
	Profile                  string `name:"aws-profile" help:"Inspect the approved stack and target metadata using this AWS profile."`
}

func runEnvironmentChange(ctx context.Context, flags environmentChangeCommand, project projectConfiguration, preview *environmentDiffCommand, output, diagnostics io.Writer) error {
	if project.Declared == nil || project.Deployment != flags.Environment {
		return publisherCLIError("select an environment from your project configuration")
	}
	environment, found := project.Declared.Environments[flags.Environment]
	if !found {
		return publisherCLIError("the selected environment is not configured")
	}
	declarations := controlv1.ProjectServiceDeclarations{}
	protocols, err := project.Declared.ServiceProtocols()
	if err != nil {
		return failure.Wrap("check service protocols", failure.ProjectConfigInvalid, err)
	}
	for name, protocol := range protocols {
		declarations[name] = controlv1.ServiceProtocol(protocol)
	}
	source, err := project.SourceIdentity(ctx)
	if err != nil {
		return failure.Wrap("identify applied project", failure.ProjectConfigInvalid, err)
	}
	command := "tnl push"
	if preview != nil {
		command = "tnl diff"
	}
	session, err := openTeamSession(ctx, flags.selection(), command, diagnostics)
	if err != nil {
		return err
	}
	defer session.Close()
	current, err := session.CurrentWithDomains(ctx)
	if err != nil {
		return err
	}
	declaration, err := resolve.Declaration(ctx, project.Project, current, func(ctx context.Context, name string) (string, error) {
		resolved, err := target.ResolveTarget(ctx, project.Project, name, runtimeTargetResolver)
		if err != nil {
			return "", err
		}
		return string(*resolved.Target), nil
	})
	if err != nil {
		return err
	}
	revision := int64(0)
	existing, err := session.Authenticated().Control.GetProjectConfiguration(ctx, current.Team().Id, source.Key, project.Deployment)
	if err == nil {
		if existing.SourceFingerprint != source.Fingerprint {
			return publisherCLIError("project key belongs to another configuration source")
		}
		revision = existing.Revision
	} else if !errors.Is(err, clientcontrol.ErrNotFound) {
		return err
	}
	if err = bindProjectWorkloads(ctx, project, session.Authenticated().ServerEndpoint, &declaration, existing.Configuration); err != nil {
		return err
	}
	if preview != nil {
		saved, err := resolve.ApplyComparisonBase(ctx, session.Authenticated().Control, current.Team().Id, source.Key, project.Deployment, existing)
		if err != nil {
			return err
		}
		diff, err := compareApply(current.Team(), project.Deployment, saved, declaration, declarations, environment.Via)
		if err != nil {
			return err
		}
		if err := diff.reviewInfrastructure(ctx, session.Authenticated().Control, environment.Via, declaration, preview.Profile); err != nil {
			return err
		}
		return diff.write(output, flags.Output, current.Team().DisplayName)
	}
	applied, err := session.Authenticated().Control.ApplyProjectConfiguration(ctx, source.Key, controlv1.ApplyProjectConfigurationRequest{
		TeamId: current.Team().Id, Source: &controlv1.GitProjectSource{GitOrigin: source.Source.GitOrigin, ConfigurationPath: source.Source.ConfigurationPath}, ExpectedRevision: revision, Configuration: declaration,
		ProjectLabel: &source.Label,
		Via:          environment.Via,
		Deployment:   project.Deployment, ServiceDeclarations: declarations,
	})
	if err != nil {
		return err
	}
	if applied.Deployment != project.Deployment || applied.ProjectKey != source.Key || applied.TeamId != current.Team().Id || applied.SourceFingerprint != source.Fingerprint || applied.Revision < 1 ||
		environment.Via != nil && (applied.Via == nil || *applied.Via != *environment.Via || applied.AssignmentId == nil || *applied.AssignmentId == "") {
		return failure.Wrap("read applied project", failure.ServerResponseInvalid, errors.New("control returned another project configuration"))
	}
	if len(project.Config.Workloads) != 0 {
		team := ""
		if project.Config.Team != nil {
			team = *project.Config.Team
		}
		if err := connectorruntime.WriteBinding(project.Root, connectorruntime.Binding{Schema: 1, Server: session.Authenticated().ServerEndpoint, Team: team, TeamID: current.Team().Id, ProjectKey: source.Key, SourceID: source.Fingerprint}); err != nil {
			return failure.Wrap("write applied connection scope", failure.ProjectConfigInvalid, err)
		}
	}
	if flags.Output == statusOutputJSON {
		return json.NewEncoder(output).Encode(applied)
	}
	summary := "Saved " + applied.Deployment
	if applied.Via != nil {
		summary += " via " + *applied.Via
	}
	return writeResult(output, clioutput.Line(summary+" for team "+current.Team().DisplayName+" ("+countState(len(applied.Services), "service", "services")+")."))
}

func (a *commandApp) newDiffCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "diff", Short: "Compare one environment with its saved configuration.", GroupID: "deploy"}
	a.leaf(cmd, &a.flags.Diff, func(call commandCall) error {
		return runEnvironmentChange(call.ctx, a.flags.Diff.environmentChangeCommand, call.project, &a.flags.Diff, a.out, a.errOut)
	})
	return cmd
}

func (a *commandApp) newPushCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use: "push", Short: "Save an environment and assign its services.", GroupID: "deploy",
		Long: "Save one environment's services and workloads. Remote services use the integration named by via. The command returns after control saves the configuration, before publishers are ready.",
	}
	a.leaf(cmd, &a.flags.Push, func(call commandCall) error {
		return runEnvironmentChange(call.ctx, a.flags.Push, call.project, nil, a.out, a.errOut)
	})
	return cmd
}
