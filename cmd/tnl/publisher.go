package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"
	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/failure"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/spf13/cobra"
)

func publisherCLIError(message string) error {
	return failure.Wrap("select publisher identity", failure.InvalidTunnelFlags, errors.New(message))
}

type publisherCommand struct {
	Pair   pairHostCommand
	Serve  runHostCommand
	Status struct {
		hostFlags `embed:""`
		Output    statusOutputMode `name:"output" enum:"human,json" default:"human"`
	}
	Unpair hostFlags
}

func (a *commandApp) newPublisherCommand() *cobra.Command {
	f := &a.flags.Publisher
	group := &cobra.Command{Use: "publisher", Short: "Pair and run a self-managed publisher.", GroupID: "deploy"}
	pair := &cobra.Command{Use: "pair", Short: "Request team approval for this installation.",
		Long: "Save the installation key and print a setup URL. A team administrator checks the fingerprint and approves the host in the browser."}
	a.leaf(pair, &f.Pair, func(call commandCall) error { return a.pairHost(call.ctx, f.Pair) })
	serve := &cobra.Command{Use: "serve", Short: "Serve all environments assigned to this installation.",
		Long: "Use the saved pairing and wait for approval and assignments. Run in the foreground or use --install with a running tnl supervisor."}
	a.leaf(serve, &f.Serve, func(call commandCall) error { return a.runHost(call.ctx, f.Serve) })
	status := &cobra.Command{Use: "status", Short: "Show this installation and its local publisher processes.",
		Long: "Read the saved pairing and local process status. Use tnl integration publishers NAME to see processes across the integration."}
	a.leaf(status, &f.Status, func(call commandCall) error {
		return a.hostStatus(call.ctx, f.Status.hostFlags, f.Status.Output)
	})
	unpair := &cobra.Command{Use: "unpair", Short: "Remove this stopped installation's local pairing and signing key.",
		Long: "Stop all local publishers for this installation first. Unpair keeps service certificates and leaves the team's integration in place."}
	a.leaf(unpair, &f.Unpair, func(call commandCall) error {
		h, err := f.Unpair.host()
		if err != nil {
			return err
		}
		if err := h.Unpair(call.ctx); err != nil {
			return hostRunError(err)
		}
		return writeResult(a.out, clioutput.Line("Unpaired "+h.Name+" on this machine."))
	})
	group.AddCommand(pair, serve, status, unpair)
	return group
}

type hostFlags struct {
	Name     string `name:"name" help:"Select a local installation when more than one is paired."`
	StateDir string `name:"state-dir" env:"TNL_STATE_DIR" type:"path" help:"Private state directory for this host."`
}

type pairHostCommand struct {
	Name         string           `arg:"" name:"name" help:"Name for this host installation."`
	StateDir     string           `name:"state-dir" env:"TNL_STATE_DIR" type:"path" help:"Private state directory for this host."`
	Server       string           `name:"server" env:"TNL_SERVER" help:"Control URL. Defaults to https://control.tnl.dev."`
	Team         string           `name:"team" required:"" help:"Team that will approve this host."`
	Registration string           `name:"registration" help:"Pending registration from the setup page. Omit to start from this host."`
	Output       statusOutputMode `name:"output" enum:"human,json" default:"human"`
}

type runHostCommand struct {
	telemetry         *clienttelemetry.Collector
	telemetryDisabled bool
	hostFlags         `embed:""`
	systemStateFlags  `embed:""`
	Install           bool   `name:"install" help:"Keep this host running under the installed supervisor."`
	Directory         string `name:"certificates" type:"path" help:"Private certificate directory. Defaults to this host's state directory."`
	Bucket            string `name:"s3-bucket" help:"Store shared service certificates in this S3 bucket."`
	Region            string `name:"s3-region" help:"Region for the certificate bucket."`
	Endpoint          string `name:"s3-endpoint" help:"HTTPS endpoint for S3-compatible storage."`
}

func (f hostFlags) host() (deployment.Host, error) {
	if f.Name != "" && !naming.ValidServiceName(f.Name) {
		return deployment.Host{}, integrationInput("Use a local installation name such as --name office.")
	}
	root, err := clientStateRoot(f.StateDir)
	if err != nil {
		return deployment.Host{}, err
	}
	h, err := deployment.SelectHost(root, f.Name)
	if failure.Only(err, deployment.ErrHostMissing) {
		name := f.Name
		if name == "" {
			name = "NAME"
		}
		help := []string{"tnl", "publisher", "pair", name, "--team", "TEAM"}
		if f.StateDir != "" {
			help = append(help, "--state-dir", f.StateDir)
		}
		return deployment.Host{}, &commandGuidance{
			error:   failure.Wrap("select host", failure.InvalidCommand, err),
			message: "Pair this host first.",
			help:    help,
		}
	}
	return h, hostRunError(err)
}

func (a *commandApp) pairHost(ctx context.Context, f pairHostCommand) error {
	if !naming.ValidServiceName(f.Name) {
		return integrationInput("Choose a lowercase name for this host, such as office.")
	}
	root, err := clientStateRoot(f.StateDir)
	if err != nil {
		return err
	}
	host := deployment.Host{Name: f.Name, StateDir: root}
	if f.Server == "" {
		f.Server = defaultServerURL
	}
	if !naming.ValidAuthorityLabel(f.Team) {
		return integrationInput("Supply a team name with --team.")
	}
	pair, err := host.Pair(ctx, f.Server, f.Team, f.Registration)
	if failure.Only(err, deployment.ErrHostConflict) {
		return integrationInput("Check the registration and the saved pairing. Choose a different name for another installation.")
	}
	if failure.Only(err, deployment.ErrHostRunning) {
		return integrationInput("Stop the publishers waiting for the old approval, then repeat the pairing command.")
	}
	if err != nil {
		if problem, ok := errors.AsType[*clientcontrol.ProblemError](err); ok && problem.Status == http.StatusForbidden && failure.Only(err, problem) {
			return &commandGuidance{error: err, message: "Control could not verify this host. Check the server, team name and any registration from the setup page."}
		}
		return err
	}
	if f.Output == statusOutputJSON {
		return json.NewEncoder(a.out).Encode(pair)
	}
	command := []string{"tnl", "publisher", "serve"}
	_, err = deployment.SelectHost(host.StateDir, "")
	if _, ambiguous := errors.AsType[*deployment.AmbiguousHosts](err); ambiguous {
		command = append(command, "--name", host.Name)
	} else if err != nil {
		return err
	}
	if f.StateDir != "" {
		command = append(command, "--state-dir", host.StateDir)
	}
	return writeResult(a.out, clioutput.Line(pair.Setup.SetupUrl), clioutput.Fields(
		clioutput.Field{Label: "host fingerprint", Value: pair.Fingerprint}),
		clioutput.Text("Check the fingerprint and approve this host on the setup page. To start the publisher:"),
		clioutput.Line(guidanceCommand(command)))
}

func (a *commandApp) hostStatus(ctx context.Context, flags hostFlags, output statusOutputMode) error {
	h, err := flags.host()
	if err != nil {
		return err
	}
	status, err := h.Status(ctx)
	if err != nil {
		return hostRunError(err)
	}
	if output == statusOutputJSON {
		return json.NewEncoder(a.out).Encode(status)
	}
	fields := clioutput.Fields(
		clioutput.Field{Label: "installation", Value: status.Name},
		clioutput.Field{Label: "team", Value: status.Team},
		clioutput.Field{Label: "server", Value: status.Server},
		clioutput.Field{Label: "host fingerprint", Value: status.Fingerprint},
	)
	var rows [][]string
	for _, p := range status.Processes {
		id := p.Publisher
		if id == "" {
			id = "-"
		}
		rows = append(rows, []string{id, p.State, strconv.Itoa(p.Ready) + "/" + strconv.Itoa(p.Services)})
	}
	return writeResult(a.out, fields, clioutput.Table([]string{"PUBLISHER", "STATUS", "READY"}, rows, "No local publishers running."))
}

var pinnedPublisherImage = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[a-f0-9]{64}$`)

func (a *commandApp) runHost(ctx context.Context, f runHostCommand) error {
	if image := os.Getenv("TNL_IMAGE"); image != "" && (len(image) > 512 || !pinnedPublisherImage.MatchString(image)) {
		return publisherCLIError("TNL_IMAGE must be a published immutable image@sha256 digest")
	}
	host, err := f.host()
	if err != nil {
		return err
	}
	storage := deployment.HostCertificates{Directory: f.Directory, Bucket: f.Bucket, Endpoint: f.Endpoint, Region: f.Region}
	if f.User {
		return integrationInput("Use --install for the user supervisor or --install --system for the system supervisor.")
	}
	if !f.Install && (f.System || f.SystemStateDir != "") {
		return integrationInput("Use --install to select a supervisor.")
	}
	if storage.Validate() != nil {
		return integrationInput("Use --certificates or provide an S3 bucket and region with an optional HTTPS endpoint.")
	}
	if f.Install {
		options, err := f.options()
		if err != nil {
			return err
		}
		if err := requireInstalledService(ctx, options, nil); err != nil {
			return err
		}
		registry, err := installedjobs.Open(ctx, installedjobs.OpenOptions{Root: options.Root, User: options.User})
		if err != nil {
			return err
		}
		job, err := registry.InstallHost(ctx, host, storage, f.telemetryDisabled)
		if err = errors.Join(hostRunError(err), registry.Close()); err != nil {
			return err
		}
		command := []string{"tnl", "publisher", "status"}
		if f.Name != "" {
			command = append(command, "--name", host.Name)
		}
		if f.StateDir != "" {
			command = append(command, "--state-dir", host.StateDir)
		}
		return writeResult(a.out, clioutput.Line("Installed publisher "+host.Name+"."),
			clioutput.Fields(clioutput.Field{Label: "job ID", Value: job.ID}, clioutput.Field{Label: "state", Value: string(job.Status.State)}),
			clioutput.Line(guidanceCommand(command)))
	}
	r, err := host.Runtime(ctx, storage)
	if err != nil {
		return hostRunError(err)
	}
	r.Telemetry = f.telemetry
	return a.serveHost(ctx, r)
}

func hostRunError(err error) error {
	if choices, ok := errors.AsType[*deployment.AmbiguousHosts](err); ok && failure.Only(err, choices) {
		return integrationInput("Select a local installation with --name NAME. Paired here: " + strings.Join(choices.Names, ", ") + ".")
	}
	switch {
	case failure.Only(err, deployment.ErrHostMissing):
		return integrationInput("The selected installation is no longer paired.")
	case failure.Only(err, deployment.ErrHostRunning):
		return integrationInput("Stop all local publishers for this installation before unpairing.")
	case failure.Only(err, deployment.ErrHostConflict):
		return integrationInput("Check the host installation and its private key in the selected state directory.")
	default:
		return err
	}
}

func (a *commandApp) serveHost(ctx context.Context, r deployment.IntegrationRuntime) error {
	var last string
	r.Observe = func(s deployment.IntegrationStatus) {
		message := ""
		switch {
		case s.PendingApproval:
			message = "Waiting for team approval."
		case s.Current && s.Services == 0:
			message = s.DisplayID + ": waiting for assigned services."
		case s.Current:
			message = s.DisplayID + ": " + strconv.Itoa(s.Ready) + "/" + strconv.Itoa(s.Services) + " ready."
		}
		if message != "" && message != last {
			_ = writeResult(a.errOut, clioutput.Text(message))
		}
		last = message
	}
	r.PublicationFailed = func(id string, err error) {
		_ = writeResult(a.errOut, clioutput.Text("Could not publish "+id+". Retrying."))
	}
	err := r.Serve(ctx)
	// the host signs its own registration. a personal login cannot renew it.
	if problem, ok := errors.AsType[*clientcontrol.ProblemError](err); ok &&
		(problem.Status == http.StatusUnauthorized || problem.Status == http.StatusForbidden) &&
		failure.OnlyAny(err, clientcontrol.ErrUnauthenticated, problem) {
		return &commandGuidance{
			error:   failure.Wrap("register publisher", failure.ServerDenied, err),
			message: "Control rejected this installation. Check the integration with a team administrator. If the approval request expired, repeat the original pairing command.",
		}
	}
	return hostRunError(err)
}
