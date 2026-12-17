package main

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"

	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/spf13/cobra"
)

type verifyCommand struct {
	scopedTeamFlags `embed:""`
	Service         string           `arg:"" name:"service" optional:"" help:"Configured service name. Defaults to all services in the environment."`
	Environment     string           `name:"env" required:"" help:"Remote environment from the project configuration."`
	Publisher       string           `name:"publisher" help:"Check only this running publisher ID. Never start or switch to another publisher."`
	Output          statusOutputMode `name:"output" enum:"human,json" default:"human"`
}

type verification struct {
	Service    string `json:"service"`
	Protocol   string `json:"protocol"`
	Hostname   string `json:"hostname,omitempty"`
	VisitorTLS bool   `json:"visitor_tls"`
	Reason     string `json:"reason,omitempty"`
}

func (a *commandApp) newVerifyCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "verify", Short: "Check visitor TLS through a connector.", GroupID: "deploy",
		Long: "Open a temporary connection to each selected service. This can start an on-demand publisher. Use tnl status --env NAME to read saved observations instead.\n\nVisitor TLS ends at the publisher. This check sends no application request, database login or query."}
	a.leaf(cmd, &a.flags.Verify, a.verify)
	return cmd
}

func (a *commandApp) verify(call commandCall) (result error) {
	f, project := a.flags.Verify, call.project
	invalid := func(message string) error {
		return invalidCommandInput(call.command, errors.New(message), message)
	}
	if f.Environment == "local" {
		return invalid("Use tnl wait to check local services.")
	}
	if project.Declared == nil || project.Deployment != f.Environment || len(project.Config.Services) == 0 {
		return invalid("Select a remote environment with services in your project configuration.")
	}
	if f.Publisher != "" && !naming.ValidPublisherDisplayID(f.Publisher) {
		return invalid("Use a publisher ID from tnl status --env NAME.")
	}
	names := slices.Sorted(maps.Keys(project.Config.Services))
	if f.Service != "" {
		if _, ok := project.Config.Services[f.Service]; !ok {
			return invalid("Select a service configured in this environment.")
		}
		names = []string{f.Service}
	}
	session, err := connectorOperations().OpenSession(call.ctx, f.connectorSession(), "tnl verify", a.errOut)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, session.Close()) }()
	checks := make([]verification, 0, len(names))
	for _, name := range names {
		if call.ctx.Err() != nil {
			return errors.Join(result, call.ctx.Err())
		}
		stop := clioutput.StartProgress(call.ctx, a.out, a.errOut, f.Output != statusOutputJSON, "Checking "+name)
		hostname, err := session.Verify(call.ctx, project.Project, name, f.Publisher)
		stop()
		check := verification{Service: name, Protocol: config.Protocol(project.Config.Services[name]), Hostname: hostname, VisitorTLS: err == nil}
		if err != nil {
			check.Reason = commandDiagnosticFor(err).Reason
			result = errors.Join(result, err)
		}
		checks = append(checks, check)
	}
	return errors.Join(result, f.write(a.out, checks))
}

func (f verifyCommand) write(output io.Writer, checks []verification) error {
	if f.Output == statusOutputJSON {
		return json.NewEncoder(output).Encode(struct {
			SchemaVersion int            `json:"schema_version"`
			Environment   string         `json:"environment"`
			Services      []verification `json:"services"`
		}{1, f.Environment, checks})
	}
	status := func(check verification) string {
		if check.VisitorTLS {
			return "verified"
		}
		return "failed"
	}
	if f.Service != "" {
		check := checks[0]
		fields := []clioutput.Field{{Label: "Service", Value: check.Service}, {Label: "Environment", Value: f.Environment},
			{Label: "Protocol", Value: check.Protocol}, {Label: "Visitor TLS", Value: status(check)}}
		if check.Hostname != "" {
			fields = append(fields, clioutput.Field{Label: "Hostname", Value: check.Hostname})
		}
		return writeResult(output, clioutput.Fields(fields...))
	}
	rows := make([][]string, 0, len(checks))
	for _, check := range checks {
		rows = append(rows, []string{check.Service, check.Protocol, status(check), check.Hostname})
	}
	return writeResult(output, clioutput.Table([]string{"SERVICE", "PROTOCOL", "VISITOR TLS", "HOSTNAME"}, rows, "No services."))
}
