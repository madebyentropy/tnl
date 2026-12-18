package main

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/madebyentropy/tnl/internal/clioutput"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
)

type hostFlags struct {
	Name     string `arg:"" name:"name" help:"Local name for this host installation."`
	StateDir string `name:"state-dir" env:"TNL_STATE_DIR" type:"path" help:"Private state directory for this host."`
}

type pairHostCommand struct {
	hostFlags    `embed:""`
	Server       string           `name:"server" env:"TNL_SERVER" help:"Control URL. Defaults to https://control.tnl.dev."`
	Team         string           `name:"team" required:"" help:"Team that will approve this host."`
	Registration string           `name:"registration" help:"Pending registration from the setup page. Omit to start from this host."`
	Output       statusOutputMode `name:"output" enum:"human,json" default:"human"`
}

type runHostCommand struct {
	hostFlags        `embed:""`
	systemStateFlags `embed:""`
	Install          bool   `name:"install" help:"Keep this host running under the installed supervisor."`
	Directory        string `name:"certificates" type:"path" help:"Private certificate directory. Defaults to this host's state directory."`
	Bucket           string `name:"s3-bucket" help:"Store shared service certificates in this S3 bucket."`
	Region           string `name:"s3-region" help:"Region for the certificate bucket."`
	Endpoint         string `name:"s3-endpoint" help:"HTTPS endpoint for S3-compatible storage."`
}

func (f hostFlags) host() (deployment.Host, error) {
	if !naming.ValidServiceName(f.Name) {
		return deployment.Host{}, integrationInput("Choose a lowercase name for this host, such as datacenter.")
	}
	root, err := clientStateRoot(f.StateDir)
	return deployment.Host{Name: f.Name, StateDir: root}, err
}

func (a *commandApp) pairHost(ctx context.Context, f pairHostCommand) error {
	host, err := f.host()
	if err != nil {
		return err
	}
	if f.Server == "" {
		f.Server = defaultServerURL
	}
	if !naming.ValidAuthorityLabel(f.Team) {
		return integrationInput("Supply a team name with --team.")
	}
	pair, err := host.Pair(ctx, f.Server, f.Team, f.Registration)
	if errors.Is(err, deployment.ErrHostConflict) {
		return integrationInput("Check the registration and the saved host. Use a separate state directory for another installation.")
	}
	if err != nil {
		return err
	}
	if f.Output == statusOutputJSON {
		return json.NewEncoder(a.out).Encode(pair)
	}
	command := []string{"tnl", "integration", "run", host.Name}
	if f.StateDir != "" {
		command = append(command, "--state-dir", host.StateDir)
	}
	return writeResult(a.out, clioutput.Line(pair.Setup.SetupUrl), clioutput.Fields(
		clioutput.Field{Label: "host fingerprint", Value: pair.Fingerprint}),
		clioutput.Text("Check the fingerprint on the setup page. After approval, run:"),
		clioutput.Line(guidanceCommand(command)))
}

func (a *commandApp) runHost(ctx context.Context, f runHostCommand) error {
	host, err := f.host()
	if err != nil {
		return err
	}
	storage := deployment.HostCertificates{Directory: f.Directory, Bucket: f.Bucket, Endpoint: f.Endpoint, Region: f.Region}
	if f.User || !f.Install && (f.System || f.SystemStateDir != "") {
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
		job, err := registry.InstallHost(ctx, host, storage)
		if err = errors.Join(hostRunError(err), registry.Close()); err != nil {
			return err
		}
		return writeInstalledPublicationReceipt(a.out, []installedjobs.Job{job}, job.ID)
	}
	r, err := host.Runtime(ctx, storage)
	if err != nil {
		return hostRunError(err)
	}
	return a.serveHost(ctx, r)
}

func hostRunError(err error) error {
	switch {
	case errors.Is(err, deployment.ErrHostMissing):
		return integrationInput("Pair this host first with tnl integration pair.")
	case errors.Is(err, deployment.ErrHostConflict):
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
			message = "Waiting for assigned services."
		case s.Current:
			message = s.DisplayID + ": " + strconv.Itoa(s.Ready) + " of " + strconv.Itoa(s.Services) + " services ready."
		}
		if message != "" && message != last {
			_ = writeResult(a.errOut, clioutput.Text(message))
		}
		last = message
	}
	r.PublicationFailed = func(id string, err error) {
		_ = writeResult(a.errOut, clioutput.Text("Could not publish "+id+". Retrying."))
	}
	return r.Serve(ctx)
}
