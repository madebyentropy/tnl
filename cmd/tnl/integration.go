package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	awsstack "github.com/madebyentropy/tnl/deploy/aws"
	"github.com/madebyentropy/tnl/internal/client/awsdiscovery"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	projectinit "github.com/madebyentropy/tnl/internal/client/project/init"
	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type integrationCommand struct {
	Create       integrationCreateCommand
	Publishers   integrationSelection
	List         integrationFlags
	Show, Remove integrationSelection
	Rename       struct {
		integrationSelection `embed:""`
		NewName              string `arg:"" name:"new-name" help:"New integration name."`
	}
	Grant, Revoke integrationUseCommand
}

type integrationFlags struct {
	scopedTeamFlags `embed:""`
	Output          statusOutputMode `name:"output" enum:"human,json" default:"human"`
}

type integrationSelection struct {
	integrationFlags `embed:""`
	Name             string `arg:"" name:"name" help:"Integration name on the selected team."`
}

type integrationUseCommand struct {
	integrationSelection `embed:""`
	MembershipID         string `arg:"" name:"membership-id" help:"Membership ID from tnl team members."`
}

type integrationCreateCommand struct {
	integrationFlags `embed:""`
	Name             string `arg:"" name:"name" optional:"" help:"Name to use in project configuration."`
	Provider         string `name:"provider" enum:"aws,host" help:"Where publishers run: ${enum}."`
	Generate         string `name:"generate" enum:"cloudformation,pulumi,terraform" help:"Write AWS infrastructure offline: ${enum}. No sign-in or AWS profile required."`
	OutputDir        string `name:"output-dir" help:"Directory for generated infrastructure. Defaults to ./tnl in the current directory."`
	AWSCatalog       string `name:"aws-catalog" help:"Use this regional artifact catalog JSON file with --generate."`
	Profile          string `name:"aws-profile" help:"AWS profile for account and region discovery."`
	Account          string `name:"aws-account" help:"Expected AWS account number. With --aws-region, setup can start without an AWS profile."`
	Region           string `name:"aws-region" help:"AWS region. Defaults to the profile's region."`
	NoOpen           bool   `name:"no-open" help:"Print the setup URL without opening a browser."`
}

func integrationInput(message string) error {
	return &commandGuidance{error: failure.Wrap("select integration", failure.InvalidCommand, errors.New(message)), message: message}
}

type setupQuestions struct {
	input *bufio.Scanner
	out   io.Writer
}

func (q setupQuestions) ask(question string, choices ...string) (string, error) {
	blocks := []clioutput.Block{clioutput.Text(question)}
	for i, choice := range choices {
		blocks = append(blocks, clioutput.Line("  "+strconv.Itoa(i+1)+". "+choice))
	}
	if err := writeResult(q.out, blocks...); err != nil {
		return "", err
	}
	if !q.input.Scan() {
		return "", integrationInput("Setup canceled.")
	}
	return strings.TrimSpace(q.input.Text()), nil
}

func (f *integrationCreateCommand) specification(ctx context.Context, input io.Reader, interactive bool, diagnostics io.Writer) (controlv1.IntegrationSpec, error) {
	return f.chooseSpec(ctx, setupQuestions{bufio.NewScanner(input), diagnostics}, interactive)
}

func (f *integrationCreateCommand) chooseSpec(ctx context.Context, q setupQuestions, interactive bool) (controlv1.IntegrationSpec, error) {
	var spec controlv1.IntegrationSpec
	prompt := q.ask
	if f.Generate != "" && f.Provider == "" {
		f.Provider = "aws"
	}
	if !interactive && (f.Name == "" || f.Provider == "") {
		return spec, integrationInput("Supply an integration name and --provider aws or --provider host.")
	}
	if f.Provider == "" {
		answer, err := prompt("Where should publishers run?", "AWS", "Self-managed host")
		if err != nil {
			return spec, err
		}
		switch strings.ToLower(answer) {
		case "1", "aws":
			f.Provider = "aws"
		case "2", "host":
			f.Provider = "host"
		default:
			return spec, integrationInput("Choose AWS or a self-managed host.")
		}
	}
	if f.Provider == "aws" && interactive && f.Generate == "" {
		i, err := q.choose("How do you want to deploy?", "AWS Console", "Generate CloudFormation", "Generate Pulumi", "Generate Terraform")
		if err != nil {
			return spec, err
		}
		f.Generate = [...]string{"", "cloudformation", "pulumi", "terraform"}[i]
	}
	if f.OutputDir != "" && f.Generate == "" {
		return spec, integrationInput("Use --output-dir with --generate.")
	}
	if f.AWSCatalog != "" && f.Generate == "" {
		return spec, integrationInput("Use --aws-catalog with --generate.")
	}
	if f.Generate != "" && (f.Provider != "aws" || f.Profile != "" || f.Account != "" || f.Region != "") {
		return spec, integrationInput("Generate AWS infrastructure without --aws-profile, --aws-account or --aws-region. Choose the AWS account and region at deployment.")
	}
	spec.Provider = controlv1.IntegrationSpecProvider(f.Provider)
	switch f.Provider {
	case "host":
		if f.Profile != "" || f.Account != "" || f.Region != "" {
			return spec, integrationInput("Use --aws-profile, --aws-account and --aws-region only with --provider aws.")
		}
		spec.Compute = "host"
	case "aws":
		spec.Compute = "ecs"
		if f.Generate != "" {
			break
		}
		if interactive && f.Profile == "" && f.Account == "" {
			profiles := awsdiscovery.Profiles(ctx)
			answer, err := prompt("AWS profile (press Enter for the current profile)", profiles...)
			if err != nil {
				return spec, err
			}
			if n, err := strconv.Atoi(answer); err == nil && n > 0 && n <= len(profiles) {
				answer = profiles[n-1]
			}
			f.Profile = answer
		}
		account, err := awsdiscovery.Select(ctx, f.Profile, awsdiscovery.Account{ID: f.Account, Region: f.Region})
		if errors.Is(err, awsdiscovery.ErrRegion) && interactive {
			f.Region, err = prompt("AWS region")
			if err != nil {
				return spec, err
			}
			account, err = awsdiscovery.Select(ctx, f.Profile, awsdiscovery.Account{ID: f.Account, Region: f.Region})
		}
		if err != nil {
			if ctx.Err() != nil {
				return spec, ctx.Err()
			}
			return spec, integrationInput(err.Error() + ".")
		}
		spec.AccountId, spec.Region = account.ID, account.Region
		if interactive {
			if err := writeResult(q.out, clioutput.Line("AWS "+account.ID+"  "+account.Region)); err != nil {
				return spec, err
			}
		}
	default:
		return spec, integrationInput("Choose --provider aws or --provider host.")
	}
	if f.Name == "" {
		name, err := q.label("Integration name")
		if err != nil {
			return spec, err
		}
		f.Name = name
	}
	if !naming.ValidServiceName(f.Name) {
		return spec, integrationInput("Choose a lowercase integration name, such as aws-production.")
	}
	spec.Name = f.Name
	return spec, nil
}

func (a *commandApp) newIntegrationCommand() *cobra.Command {
	f := &a.flags.Integration
	group := &cobra.Command{Use: "integration", Short: "Pair and manage infrastructure for your team.", GroupID: "deploy"}
	add := func(name, short string, options any, flags *integrationFlags, selection *integrationSelection) {
		cmd := &cobra.Command{Use: name, Short: short}
		a.leaf(cmd, options, func(call commandCall) error {
			return a.runIntegration(call.ctx, name, *flags, selection)
		})
		group.AddCommand(cmd)
	}
	add("create", "Generate infrastructure or start pairing an integration.", &f.Create, &f.Create.integrationFlags, nil)
	add("list", "List your team's integrations.", &f.List, &f.List, nil)
	add("show", "Show compute, pairing status and your access.", &f.Show, &f.Show.integrationFlags, &f.Show)
	add("rename", "Change an integration's name.", &f.Rename, &f.Rename.integrationFlags, &f.Rename.integrationSelection)
	add("remove", "Remove an unassigned integration from tnl.", &f.Remove, &f.Remove.integrationFlags, &f.Remove)
	add("grant", "Allow a team member to assign environments to an integration.", &f.Grant, &f.Grant.integrationFlags, &f.Grant.integrationSelection)
	add("revoke", "Revoke a member's permission to assign environments.", &f.Revoke, &f.Revoke.integrationFlags, &f.Revoke.integrationSelection)
	add("publishers", "List current publishers across projects as a team administrator.", &f.Publishers, &f.Publishers.integrationFlags, &f.Publishers)
	return group
}

func (a *commandApp) runIntegration(ctx context.Context, action string, flags integrationFlags, selection *integrationSelection) error {
	f := &a.flags.Integration
	interactive := flags.Output != statusOutputJSON && term.IsTerminal(int(os.Stdin.Fd()))
	var spec controlv1.IntegrationSpec
	var err error
	if action == "create" {
		spec, err = f.Create.specification(ctx, os.Stdin, interactive, a.errOut)
		if err != nil {
			return err
		}
		if f.Create.Generate != "" {
			return f.Create.generate(a.flags.Cwd, a.out)
		}
	}
	s, err := openTeamSession(ctx, flags.selection(), "tnl integration "+action, a.errOut)
	if err != nil {
		return err
	}
	defer s.Close()
	current, err := s.Current(ctx)
	if err != nil {
		return err
	}
	team, client := current.Team(), s.Authenticated().Control
	var item controlv1.Integration
	if selection != nil {
		item, err = client.IntegrationByName(ctx, team.Id, selection.Name)
		if errors.Is(err, clientcontrol.ErrNotFound) {
			return &commandGuidance{error: err, message: "Integration not found on this team.", help: []string{"tnl", "integration", "list"}}
		}
		if err != nil {
			return err
		}
	}
	var message string
	switch action {
	case "publishers":
		publishers, err := client.IntegrationPublishers(ctx, team.Id, item.IntegrationId)
		if err != nil {
			if problem, ok := errors.AsType[*clientcontrol.ProblemError](err); ok && problem.Problem.Code == controlv1.Forbidden && failure.Only(err, problem) {
				return &commandGuidance{error: err, message: "Only team administrators can list publishers for this integration."}
			}
			return err
		}
		if flags.Output == statusOutputJSON {
			return json.NewEncoder(a.out).Encode(controlv1.IntegrationPublisherPage{Publishers: publishers})
		}
		rows := make([][]string, 0, len(publishers))
		for _, p := range publishers {
			rows = append(rows, []string{p.Publisher, string(p.State), strconv.Itoa(p.Services), strconv.Itoa(p.Connections)})
		}
		return writeResult(a.out, clioutput.Table([]string{"PUBLISHER", "STATUS", "SERVICES", "CONNECTIONS"}, rows, "No publishers with a current lease."))
	case "list":
		items, err := client.IntegrationInventory(ctx, team.Id)
		if err != nil {
			return err
		}
		if flags.Output == statusOutputJSON {
			return json.NewEncoder(a.out).Encode(controlv1.IntegrationPage{Integrations: items})
		}
		return writeIntegrationList(a.out, items)
	case "create", "show":
		if action == "create" {
			item, err = client.CreateIntegration(ctx, team.Id, spec)
			if err != nil {
				return err
			}
		}
		setup := ""
		if !item.Paired {
			setup = s.Authenticated().ServerEndpoint + "/setup/" + item.IntegrationId
		}
		if flags.Output == statusOutputJSON {
			return json.NewEncoder(a.out).Encode(struct {
				controlv1.Integration
				SetupURL string `json:"setup_url,omitempty"`
			}{item, setup})
		}
		if err := writeIntegration(a.out, team.DisplayName, item, setup); err != nil {
			return err
		}
		if action == "create" && interactive && !f.Create.NoOpen && setup != "" {
			if err := openBrowser(setup); err != nil {
				return writeResult(a.errOut, clioutput.Text("Open the setup URL above to continue."))
			}
		}
		return nil
	case "rename":
		err = client.RenameIntegration(ctx, team.Id, item.IntegrationId, f.Rename.NewName)
		message = "Renamed " + item.Spec.Name + " to " + f.Rename.NewName + "."
	case "remove":
		err = client.RemoveIntegration(ctx, team.Id, item.IntegrationId)
		message = "Removed " + item.Spec.Name + " from tnl."
	case "grant", "revoke":
		member := f.Grant.MembershipID
		message = "Granted permission to use " + item.Spec.Name + "."
		if action == "revoke" {
			member = f.Revoke.MembershipID
			message = "Revoked permission to use " + item.Spec.Name + "."
		}
		err = client.SetIntegrationUse(ctx, team.Id, item.IntegrationId, member, action == "grant")
	}
	if err != nil {
		return err
	}
	if flags.Output == statusOutputJSON {
		return json.NewEncoder(a.out).Encode(struct {
			ID     string `json:"integration_id"`
			Action string `json:"action"`
		}{item.IntegrationId, action})
	}
	return writeResult(a.out, clioutput.Line(message))
}

func (f integrationCreateCommand) generate(cwd string, out io.Writer) error {
	team := f.Team
	if team == "" {
		team = f.ProjectTeam
	}
	dir := f.OutputDir
	if dir == "" {
		dir = "tnl"
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(cwd, dir)
	}
	path := f.AWSCatalog
	if path != "" && !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	generated, err := projectinit.GenerateAWSIntegration(dir, f.Generate, f.Name, team, f.ServerURL, path)
	if err != nil {
		return integrationInput(err.Error())
	}
	if f.Output == statusOutputJSON {
		return json.NewEncoder(out).Encode(struct {
			Name   string   `json:"name"`
			Format string   `json:"format"`
			Files  []string `json:"files"`
		}{f.Name, f.Generate, generated.Files})
	}
	var blocks []clioutput.Block
	for _, file := range generated.Files {
		blocks = append(blocks, clioutput.Line(file))
	}
	inputs := "your network and regional artifacts"
	if len(generated.Regions) > 0 {
		blocks = append(blocks, clioutput.Text("Included regions: "+strings.Join(generated.Regions, ", ")))
		inputs = "your network"
	}
	return writeResult(out, append(blocks, clioutput.Text("Set "+inputs+", deploy, then open the setup URL to pair "+f.Name+"."))...)
}

func integrationStatus(i controlv1.Integration) (string, string) {
	if !i.Paired {
		return "pending", "-"
	}
	if i.CanUse {
		return "paired", "yes"
	}
	return "paired", "no"
}

func writeIntegrationList(w io.Writer, items []controlv1.Integration) error {
	rows := make([][]string, 0, len(items))
	for _, i := range items {
		status, use := integrationStatus(i)
		region := i.Spec.Region
		if region == "" {
			region = "-"
		}
		rows = append(rows, []string{i.Spec.Name, string(i.Spec.Provider), string(i.Spec.Compute), region, status, use})
	}
	return writeResult(w, clioutput.Table([]string{"NAME", "PROVIDER", "COMPUTE", "REGION", "STATUS", "CAN USE"}, rows, "No integrations on this team."))
}

func writeIntegration(w io.Writer, team string, i controlv1.Integration, setup string) error {
	status, use := integrationStatus(i)
	fields := []clioutput.Field{{Label: "name", Value: i.Spec.Name}, {Label: "team", Value: team}, {Label: "provider", Value: string(i.Spec.Provider)}}
	if i.Spec.Provider == "aws" {
		fields = append(fields, clioutput.Field{Label: "compute", Value: string(i.Spec.Compute)}, clioutput.Field{Label: "account", Value: i.Spec.AccountId}, clioutput.Field{Label: "region", Value: i.Spec.Region})
		if task, ip, ok := awsstack.MonthlyCost(i.Spec.Region, 1); ok {
			fields = append(fields, clioutput.Field{Label: "estimate", Prose: true, Value: fmt.Sprintf("$%.2f per 730 hours for one default task. Public IPv4 adds $%.2f if enabled. NAT, traffic and monitoring extra.", task, ip)})
		}
	}
	fields = append(fields, clioutput.Field{Label: "status", Value: status})
	if i.Paired {
		fields = append(fields, clioutput.Field{Label: "can use", Value: use})
	} else {
		fields = append(fields, clioutput.Field{Label: "setup", Value: setup})
	}
	return writeResult(w, clioutput.Fields(fields...))
}
