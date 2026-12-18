package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/madebyentropy/tnl/internal/client/awsdiscovery"
	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	projectinit "github.com/madebyentropy/tnl/internal/client/project/init"
	"github.com/madebyentropy/tnl/internal/client/project/resolve"
	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type addCommand struct {
	scopedTeamFlags `embed:""`
	Environment     string `name:"env" help:"Use or create this environment instead of choosing one."`
	Profile         string `name:"aws-profile" help:"AWS profile for resource discovery."`
	profileChosen   bool
}

func (a *commandApp) newAddCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "add", Short: "Add a service to a project environment.", GroupID: "project",
		Long: "Choose an environment, target and access policy interactively. Edit the project configuration or print a fragment for dynamic configuration. Review the change with tnl diff before pushing."}
	a.leaf(cmd, &a.flags.Add, func(call commandCall) error {
		if !term.IsTerminal(int(os.Stdin.Fd())) || a.flags.NoConfig {
			return integrationInput("Run tnl add in a terminal with project configuration enabled.")
		}
		return a.addService(call.ctx, os.Stdin)
	})
	return cmd
}

func (q setupQuestions) choose(question string, choices ...string) (int, error) {
	for {
		answer, err := q.ask(question, choices...)
		if err != nil {
			return 0, err
		}
		if n, err := strconv.Atoi(answer); err == nil && n >= 1 && n <= len(choices) {
			return n - 1, nil
		}
		if i := slices.Index(choices, answer); i >= 0 {
			return i, nil
		}
		question = "Choose a number from this list."
	}
}

func (q setupQuestions) label(question string) (string, error) {
	for {
		name, err := q.ask(question)
		if err != nil || naming.ValidServiceName(name) {
			return name, err
		}
		question = "Use a lowercase name starting with a letter, such as orders."
	}
}

func (q setupQuestions) environment(project config.Project) (string, error) {
	names := slices.Sorted(maps.Keys(project.Environments))
	if !slices.Contains(names, "local") {
		names = append(names, "local")
	}
	index, err := q.choose("Which environment?", append(names, "Create an environment")...)
	if err != nil {
		return "", err
	}
	if index < len(names) {
		return names[index], nil
	}
	return q.label("Environment name")
}

func (a *commandApp) addService(ctx context.Context, input io.Reader) error {
	f := a.flags.Add
	selected, cwd, err := selectProjectConfiguration(ctx, *a.flags)
	if err != nil {
		return err
	}
	project, err := clientproject.ReadDeclarations(ctx, selected, cwd, [32]byte{})
	if err != nil {
		return failure.Wrap("read project configuration", failure.ProjectConfigInvalid, err)
	}
	var declared config.Project
	if project.Declared != nil {
		declared = *project.Declared
	} else {
		project.Root = cwd
	}
	editor, err := projectinit.NewServiceEditor(project)
	if err != nil {
		return failure.Wrap("read project configuration", failure.ProjectConfigInvalid, err)
	}
	q := setupQuestions{bufio.NewScanner(input), a.errOut}
	if f.Environment == "" {
		f.Environment, err = q.environment(declared)
		if err != nil {
			return err
		}
	}
	if !naming.ValidServiceName(f.Environment) {
		return integrationInput("Choose a lowercase environment name, such as production.")
	}
	add := projectinit.ServiceAddition{Environment: f.Environment}
	env, exists := declared.Environments[f.Environment]
	var spec controlv1.IntegrationSpec
	if f.Environment != "local" {
		spec, add.Team, add.Server, err = f.integration(ctx, q, declared, env)
		if err != nil {
			return err
		}
		add.Via = spec.Name
	}
	protocol, target, err := q.target(ctx, spec, f)
	if err != nil {
		return err
	}
	protocols, err := declared.ServiceProtocols()
	if err != nil {
		return failure.Wrap("read service protocols", failure.ProjectConfigInvalid, err)
	}
	for {
		add.Name, err = q.label("Service name")
		if err != nil {
			return err
		}
		_, duplicate := env.Services[add.Name]
		other := protocols[add.Name]
		if !duplicate && (other == "" || other == protocol) {
			break
		}
		message := "That name already uses " + other + "."
		if duplicate {
			message = "That service already exists in " + f.Environment + "."
		}
		if err := writeResult(a.errOut, clioutput.Text(message)); err != nil {
			return err
		}
	}
	switch protocol {
	case "http":
		add.Binding.HTTP = target
	case "postgres":
		add.Binding.Postgres = target
	case "mysql":
		add.Binding.MySQL = target
	case "kubernetes":
		add.Binding.Kubernetes = target
	case "tcp":
		add.Binding.TCP = target
	}
	access, err := q.choose("Who can connect?", "Only people with individual access", "Team members")
	if err != nil {
		return err
	}
	if access == 1 {
		add.Binding.Access = new("team")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fragment, err := editor.Add(add)
	if err != nil {
		return failure.Wrap("add project service", failure.ProjectConfigInvalid, err)
	}
	if fragment != "" {
		section := "environments"
		if exists {
			section += "." + add.Environment + ".services"
		}
		blocks := []clioutput.Block{clioutput.Text("Edit " + section + " manually. Add this entry:")}
		for line := range strings.SplitSeq(fragment, "\n") {
			blocks = append(blocks, clioutput.Literal(line))
		}
		return writeResult(a.out, append(blocks, clioutput.Line("tnl check"))...)
	}
	next := "tnl diff " + add.Environment
	if add.Environment == "local" {
		next = "tnl generate"
	}
	return writeResult(a.out, clioutput.Line("Added "+add.Name+" to "+add.Environment+"."), clioutput.Line(next))
}

func (f *addCommand) integration(ctx context.Context, q setupQuestions, project config.Project, env config.Environment) (controlv1.IntegrationSpec, string, string, error) {
	var empty controlv1.IntegrationSpec
	remote := f.selection()
	server, _, err := resolve.Server(remote.ServerURL, project.Server, remote.AccessToken)
	if err != nil {
		return empty, "", "", err
	}
	remote.ServerURL = server
	remote.ProjectTeam, err = resolve.TeamForServer(server, project.Server, project.Team)
	if err != nil {
		return empty, "", "", err
	}
	session, err := openTeamSession(ctx, remote, "tnl add", q.out)
	if err != nil {
		return empty, "", "", err
	}
	defer session.Close()
	current, err := session.Current(ctx)
	if err != nil {
		return empty, "", "", err
	}
	team, client := current.Team(), session.Authenticated().Control
	if project.Team != nil && *project.Team != team.Id && *project.Team != team.DisplayName {
		return empty, "", "", integrationInput("Choose the team configured in this project.")
	}
	items, err := client.IntegrationInventory(ctx, team.Id)
	if err != nil {
		return empty, "", "", err
	}
	items = slices.DeleteFunc(items, func(i controlv1.Integration) bool { return i.Paired && !i.CanUse })
	var selected controlv1.Integration
	if env.Via != nil {
		idx := slices.IndexFunc(items, func(i controlv1.Integration) bool { return i.Spec.Name == *env.Via })
		if idx < 0 {
			return empty, "", "", integrationInput("The configured integration is unavailable. Check tnl integration list.")
		}
		selected = items[idx]
	} else {
		var choices []string
		for _, item := range items {
			label := item.Spec.Name + " (" + string(item.Spec.Compute) + ")"
			if !item.Paired {
				label += " - awaiting pairing"
			}
			choices = append(choices, label)
		}
		idx, err := q.choose("Which integration on "+team.DisplayName+"?", append(choices, "Create an integration")...)
		if err != nil {
			return empty, "", "", err
		}
		if idx == len(items) {
			create := integrationCreateCommand{Profile: f.Profile}
			spec, err := create.chooseSpec(ctx, q, true)
			if err != nil {
				return empty, "", "", err
			}
			if create.Generate != "" {
				create.Team, create.ServerURL = team.DisplayName, session.Authenticated().ServerEndpoint
				if err := create.generate(selectedCheckout(ctx), q.out); err != nil {
					return empty, "", "", err
				}
				return spec, create.Team, create.ServerURL, nil
			}
			f.Profile, f.profileChosen = create.Profile, spec.Provider == "aws"
			selected, err = client.CreateIntegration(ctx, team.Id, spec)
			if err != nil {
				return empty, "", "", err
			}
		} else {
			selected = items[idx]
		}
	}
	server = session.Authenticated().ServerEndpoint
	setup := server + "/setup/" + selected.IntegrationId
	if err := writeIntegration(q.out, team.DisplayName, selected, setup); err != nil {
		return empty, "", "", err
	}
	return selected.Spec, team.DisplayName, server, nil
}

func (q setupQuestions) target(ctx context.Context, spec controlv1.IntegrationSpec, f addCommand) (string, *config.ProtocolTarget, error) {
	kinds := []string{"http", "postgres", "mysql", "tcp", "kubernetes"}
	choices := []string{"HTTP", "PostgreSQL", "MySQL", "TCP", "Kubernetes"}
	if spec.Provider == "aws" {
		kinds = append([]string{"rds_instance", "rds_cluster", "eks"}, kinds...)
		choices = append([]string{"RDS instance", "RDS or Aurora cluster", "EKS cluster"}, choices...)
	}
	if spec.Name == "" {
		kinds, choices = append(kinds, "app"), append(choices, "App-owned HTTP listener")
	}
	idx, err := q.choose("What is the target?", choices...)
	if err != nil {
		return "", nil, err
	}
	kind := kinds[idx]
	switch kind {
	case "rds_instance", "rds_cluster", "eks":
		return q.cloudTarget(ctx, spec, f, kind)
	case "app":
		return "http", &config.ProtocolTarget{App: new(true)}, nil
	}
	question := "Target address (host:port)"
	if kind == "http" || kind == "kubernetes" {
		question = "Target URL (including the scheme)"
	}
	address, err := q.ask(question)
	if err != nil {
		return "", nil, err
	}
	target := &config.ProtocolTarget{Address: new(config.Target(address))}
	if !strings.HasPrefix(address, "https://") && kind != "kubernetes" {
		options := []string{"Default (plaintext only on loopback or a Unix socket)", "Allow plaintext to this target"}
		if kind != "http" {
			options = append(options, "Verified TLS 1.3", "Verified TLS 1.3 with classical compatibility")
		}
		tls, err := q.choose("Publisher to target connection", options...)
		if err != nil {
			return "", nil, err
		}
		if tls != 0 {
			target.TLS = &config.TargetTLS{Disabled: tls == 1, AllowClassical: tls == 3}
		}
	}
	return kind, target, nil
}

func (q setupQuestions) cloudTarget(ctx context.Context, spec controlv1.IntegrationSpec, f addCommand, kind string) (string, *config.ProtocolTarget, error) {
	profile := f.Profile
	manual := spec.AccountId == ""
	if !manual && profile == "" && !f.profileChosen {
		profiles := awsdiscovery.Profiles(ctx)
		idx, err := q.choose("AWS profile", append(append([]string{"Current AWS credentials"}, profiles...), "Enter the resource manually")...)
		if err != nil {
			return "", nil, err
		}
		manual = idx > len(profiles)
		if !manual && idx > 0 {
			profile = profiles[idx-1]
		}
	}
	var resource awsdiscovery.Resource
	if !manual {
		items, err := awsdiscovery.Resources(ctx, profile, awsdiscovery.Account{ID: spec.AccountId, Region: spec.Region}, kind)
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		if err != nil && !errors.Is(err, awsdiscovery.ErrInventory) {
			return "", nil, integrationInput(err.Error() + ".")
		}
		if err != nil {
			if err := writeResult(q.out, clioutput.Text(err.Error()+".")); err != nil {
				return "", nil, err
			}
		} else if len(items) != 0 {
			var choices []string
			for _, item := range items {
				choices = append(choices, item.Name+" ("+item.Protocol+")")
			}
			idx, err := q.choose("Resource in "+spec.Region, append(choices, "Enter the resource manually")...)
			if err != nil {
				return "", nil, err
			}
			if idx < len(items) {
				resource = items[idx]
			}
		}
	}
	if resource.Name == "" {
		name, err := q.ask("Resource identifier")
		if err != nil {
			return "", nil, err
		}
		resource = awsdiscovery.Resource{Name: name, Protocol: "kubernetes"}
		if kind != "eks" {
			idx, err := q.choose("Database protocol", "PostgreSQL", "MySQL")
			if err != nil {
				return "", nil, err
			}
			resource.Protocol = []string{"postgres", "mysql"}[idx]
		}
	}
	target := &config.ProtocolTarget{}
	switch kind {
	case "eks":
		target.EKS = &resource.Name
	case "rds_instance":
		target.RDSInstance = &resource.Name
	case "rds_cluster":
		target.RDSCluster = &resource.Name
		idx, err := q.choose("Cluster endpoint", "Writer", "Reader")
		if err != nil {
			return "", nil, err
		}
		if idx == 1 {
			target.Endpoint = new("reader")
		}
	}
	tls, err := q.choose("Verified target TLS 1.3", "Require hybrid key agreement", "Allow classical compatibility")
	if err != nil {
		return "", nil, err
	}
	if tls == 1 {
		target.TLS = &config.TargetTLS{AllowClassical: true}
	}
	return resource.Protocol, target, nil
}
