package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type deploymentCommand struct {
	Rename    deploymentRenameCommand
	Namespace namespaceSubcommands
	List      deploymentListCommand
	Show      deploymentSelectCommand
	Delete    deploymentSelectCommand
}

type deploymentFlags struct {
	scopedTeamFlags `embed:""`
	ProjectKey      string           `name:"project-key" help:"Applied project key; defaults to this Git configuration source."`
	Output          statusOutputMode `name:"output" enum:"human,json" default:"human"`
}

type deploymentListCommand struct {
	deploymentFlags `embed:""`
	After           string `name:"after" help:"Resume after the previous page's environment ID."`
	Limit           int    `name:"limit" default:"50" help:"Maximum environments in one page, from 1 to 100."`
}

type deploymentSelectCommand struct {
	deploymentFlags `embed:""`
	Deployment      string `arg:"" name:"environment" help:"Environment name or immutable ID."`
}

func selectedDeploymentFlags(command string, flags *cli) *deploymentFlags {
	switch command {
	case "environment list":
		return &flags.Deployment.List.deploymentFlags
	case "environment show <environment>":
		return &flags.Deployment.Show.deploymentFlags
	case "environment remove <environment>":
		return &flags.Deployment.Delete.deploymentFlags
	default:
		return nil
	}
}

func runDeployment(ctx context.Context, command string, flags cli, project projectConfiguration, output, diagnostics io.Writer) error {
	selected := selectedDeploymentFlags(command, &flags)
	if selected == nil {
		return failure.Wrap("select environment operation", failure.InvalidCommand, errors.New("unknown environment operation"))
	}
	key, err := deploymentProjectKey(ctx, project, selected.ProjectKey)
	if err != nil {
		return err
	}
	if command == "environment list" && (flags.Deployment.List.Limit < 1 || flags.Deployment.List.Limit > 100 || flags.Deployment.List.After != "" && !opaqueid.Valid(flags.Deployment.List.After, "dpl_")) {
		return publisherCLIError("select --limit 1-100 and an optional environment ID with --after")
	}
	for _, selector := range []string{flags.Deployment.Show.Deployment, flags.Deployment.Delete.Deployment} {
		if selector != "" && !validDeploymentSelector(selector) {
			return publisherCLIError("select a saved environment name or ID; local is a client-side selection")
		}
	}
	session, err := openTeamSession(ctx, selected.selection(), "tnl "+strings.Split(command, " <")[0], diagnostics)
	if err != nil {
		return err
	}
	defer session.Close()
	current, err := session.Current(ctx)
	if err != nil {
		return err
	}
	team, control := current.Team().Id, session.Authenticated().Control
	if command == "environment list" {
		page, err := control.ListDeployments(ctx, team, key, flags.Deployment.List.After, flags.Deployment.List.Limit)
		if err != nil {
			return err
		}
		if len(page.Deployments) > flags.Deployment.List.Limit {
			return failure.Wrap("read environments", failure.ServerResponseInvalid, errors.New("environment page exceeded its requested limit"))
		}
		if page.NextCursor != nil && !opaqueid.Valid(*page.NextCursor, "dpl_") {
			return failure.Wrap("read environments", failure.ServerResponseInvalid, errors.New("control returned an invalid environment cursor"))
		}
		for _, deployment := range page.Deployments {
			if err = validateDeploymentResult(deployment, team, key); err != nil {
				return err
			}
		}
		if selected.Output == statusOutputJSON {
			return failure.Wrap("write environments", failure.OutputUnavailable, json.NewEncoder(output).Encode(page))
		}
		var rows [][]string
		for _, deployment := range page.Deployments {
			via := "-"
			if deployment.Via != nil {
				via = *deployment.Via
			}
			rows = append(rows, []string{deployment.Name, via, strings.Join(slices.Sorted(maps.Keys(deployment.Services)), ", ")})
		}
		blocks := []clioutput.Block{clioutput.Table([]string{"ENVIRONMENT", "VIA", "SERVICES"}, rows, "No environments.")}
		if page.NextCursor != nil {
			args := []string{"--project-key=" + key}
			if limit := flags.Deployment.List.Limit; limit != 50 {
				args = append(args, "--limit="+strconv.Itoa(limit))
			}
			scope := selected.followupScope(ctx, session, team)
			blocks = append(blocks, scope.nextPage("environment list", *page.NextCursor, args...))
		}
		return writeResult(output, blocks...)
	}
	selector := flags.Deployment.Show.Deployment
	if command == "environment remove <environment>" {
		selector = flags.Deployment.Delete.Deployment
	}
	deployment, err := control.GetDeployment(ctx, team, key, selector)
	if err != nil {
		return err
	}
	if err = validateDeploymentResult(deployment, team, key); err != nil {
		return err
	}
	if deployment.Name != selector && deployment.Id != selector {
		return failure.Wrap("read environment", failure.ServerResponseInvalid, errors.New("control returned another environment"))
	}
	if command == "environment remove <environment>" {
		if err = control.DeleteDeployment(ctx, team, key, deployment.Id, deployment.Revision); err != nil {
			return err
		}
		if selected.Output == statusOutputJSON {
			return failure.Wrap("write environment removal", failure.OutputUnavailable, json.NewEncoder(output).Encode(struct {
				ID      string `json:"id"`
				Deleted bool   `json:"deleted"`
			}{deployment.Id, true}))
		}
		return writeResult(output, clioutput.Line("Removed environment "+deployment.Name+"."))
	}
	if selected.Output == statusOutputJSON {
		return failure.Wrap("write environment", failure.OutputUnavailable, json.NewEncoder(output).Encode(deployment))
	}
	return writeResult(output, deploymentBlock(deployment))
}

func validDeploymentSelector(selector string) bool {
	return selector != "local" && (naming.ValidServiceName(selector) || opaqueid.Valid(selector, "dpl_"))
}

func deploymentProjectKey(ctx context.Context, project projectConfiguration, key string) (string, error) {
	if key == "" {
		source, err := project.SourceIdentity(ctx)
		if err != nil {
			return "", err
		}
		key = source.Key
	}
	if !naming.ValidProjectKey(key) {
		return "", publisherCLIError("pass a valid --project-key or run inside the applied Git project")
	}
	return key, nil
}

func validateDeploymentResult(deployment controlv1.Deployment, team, project string) error {
	if deployment.TeamId != team || deployment.ProjectKey != project || !opaqueid.Valid(deployment.Id, "dpl_") || !naming.ValidServiceName(deployment.Name) || deployment.Name == "local" || deployment.Revision < 1 {
		return failure.Wrap("read environment", failure.ServerResponseInvalid, errors.New("control returned another or invalid environment selection"))
	}
	for name, service := range deployment.Services {
		if !naming.ValidServiceName(name) || !validDeploymentService(service) {
			return failure.Wrap("read environment", failure.ServerResponseInvalid, errors.New("control returned an invalid service binding"))
		}
	}
	return nil
}

func validDeploymentService(service controlv1.DeploymentService) bool {
	if !service.Protocol.Valid() || service.TrustRevision < 1 {
		return false
	}
	if !opaqueid.Valid(service.Id, opaqueid.ServicePrefix) {
		return false
	}
	if endpoint := service.Endpoint; endpoint != nil {
		return serviceendpoint.Valid(string(service.Protocol), endpoint.Hostname, endpoint.Port, endpoint.Public)
	}
	return true
}

func deploymentBlock(deployment controlv1.Deployment) clioutput.Block {
	fields := []clioutput.Field{{Label: "Environment", Value: deployment.Name}}
	if deployment.Via != nil {
		fields = append(fields, clioutput.Field{Label: "Integration", Value: *deployment.Via})
	}
	blocks := []clioutput.Block{clioutput.Fields(fields...)}
	if len(deployment.Services) == 0 {
		blocks = append(blocks, clioutput.Line("No services."))
	}
	for _, name := range slices.Sorted(maps.Keys(deployment.Services)) {
		service := deployment.Services[name]
		fields := []clioutput.Field{{Label: "protocol", Value: string(service.Protocol)}}
		if endpoint := service.Endpoint; endpoint != nil {
			if endpoint.Public {
				// validateDeploymentResult has already checked the endpoint.
				address, _ := servicePublicAddress(service.Protocol, endpoint)
				fields = append(fields, clioutput.Field{Label: "public address", Value: address})
			} else {
				fields = append(fields, clioutput.Field{Label: "connector-only hostname", Value: endpoint.Hostname})
			}
		}
		target := deployment.Targets[name]
		if target.Address != nil {
			fields = append(fields, clioutput.Field{Label: "target", Value: *target.Address})
		} else if target.Discovery != nil {
			discovery := target.Discovery
			if discovery.Cluster != nil {
				fields = append(fields, clioutput.Field{Label: string(discovery.Type) + " cluster", Value: *discovery.Cluster})
			}
			if discovery.Instance != nil {
				fields = append(fields, clioutput.Field{Label: "rds instance", Value: *discovery.Instance})
			}
			if discovery.Endpoint != nil {
				fields = append(fields, clioutput.Field{Label: "endpoint", Value: string(*discovery.Endpoint)})
			}
			fields = append(fields, clioutput.Field{Label: "region", Value: discovery.Region})
		}
		if target.Tls != nil {
			fields = append(fields, clioutput.Field{Label: "target TLS", Value: "verification enabled"})
			if target.Tls.Hostname != nil {
				fields = append(fields, clioutput.Field{Label: "TLS hostname", Value: *target.Tls.Hostname})
			}
		}
		blocks = append(blocks, clioutput.Section(name, clioutput.Fields(fields...)))
	}
	return clioutput.Section("", blocks...)
}

type namespaceSubcommands struct {
	Rename deploymentNamespaceRenameCommand
}

func (a *commandApp) newEnvironmentCommand() *cobra.Command {
	f := a.flags
	cDeployment := &cobra.Command{
		Use: "environment", Short: "Manage saved environments and their service targets.", GroupID: "deploy",
		Long: "Inspect and manage saved environments. Use tnl diff NAME to review changes and tnl push NAME to save them.",
	}
	cDeploymentRename := &cobra.Command{Use: "rename", Short: "Rename an environment selector without changing endpoints."}
	a.leaf(cDeploymentRename, &f.Deployment.Rename, func(call commandCall) error {
		return runDeploymentRename(call.ctx, f.Deployment.Rename, call.project, a.out, a.errOut)
	})
	cDeployment.AddCommand(cDeploymentRename)
	cDeploymentNamespace := &cobra.Command{Use: "namespace", Short: "Manage an environment's DNS namespace separately from its selector."}
	cDeploymentNamespaceRename := &cobra.Command{
		Use: "rename", Short: "Move the environment's service hostnames to a new namespace.",
		Long: "This changes the service hostnames. Get the current revision from tnl status --server-only --env NAME --output json. After a lost reply, retry with the same revision, request ID, and arguments.",
	}
	a.leaf(cDeploymentNamespaceRename, &f.Deployment.Namespace.Rename, func(call commandCall) error {
		return runDeploymentNamespaceRename(call.ctx, f.Deployment.Namespace.Rename, call.project, a.out, a.errOut)
	})
	cDeploymentNamespace.AddCommand(cDeploymentNamespaceRename)
	cDeployment.AddCommand(cDeploymentNamespace)
	cDeploymentList := &cobra.Command{Use: "list", Short: "List environments in the selected project."}
	a.leaf(cDeploymentList, &f.Deployment.List, func(call commandCall) error {
		return runDeployment(call.ctx, "environment list", *f, call.project, a.out, a.errOut)
	})
	cDeployment.AddCommand(cDeploymentList)
	cDeploymentShow := &cobra.Command{Use: "show", Short: "Show one saved environment by name or ID."}
	a.leaf(cDeploymentShow, &f.Deployment.Show, func(call commandCall) error {
		return runDeployment(call.ctx, "environment show <environment>", *f, call.project, a.out, a.errOut)
	})
	cDeployment.AddCommand(cDeploymentShow)
	cDeploymentDelete := &cobra.Command{Use: "remove", Short: "Remove a saved environment."}
	a.leaf(cDeploymentDelete, &f.Deployment.Delete, func(call commandCall) error {
		return runDeployment(call.ctx, "environment remove <environment>", *f, call.project, a.out, a.errOut)
	})
	cDeployment.AddCommand(cDeploymentDelete)
	return cDeployment
}
