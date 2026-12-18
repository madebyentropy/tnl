package main

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/connector"
)

func writeNativeConnection(output io.Writer, profile connector.Profile, mode statusOutputMode, listen, stateDir string) error {
	return writeConnectorReady(output, profile, mode, listen, stateDir, false)
}

func writeConnectorReady(output io.Writer, profile connector.Profile, mode statusOutputMode, listen, stateDir string, installed bool) error {
	if mode == statusOutputJSON {
		return json.NewEncoder(output).Encode(profile)
	}
	var blocks []clioutput.Block
	if len(profile.Command) > 0 {
		command := make([]string, len(profile.Command))
		for i, argument := range profile.Command {
			command[i] = shellWord(argument)
		}
		blocks = append(blocks, clioutput.Literal(strings.Join(command, " ")))
	} else if profile.Protocol == config.ProtocolHTTP && profile.URL != "" {
		blocks = append(blocks, clioutput.Literal(profile.URL))
	}
	lifetime := "Ctrl+C to stop."
	if profile.JobID != "" && !installed {
		lifetime = "Running in the background."
	} else if installed {
		lifetime = "Installed; running in the background."
	}
	if listen != "" {
		blocks = append(blocks, clioutput.Line("Listening on "+listen+". "+lifetime))
	}
	switch profile.Protocol {
	case config.ProtocolHTTP:
		blocks = append(blocks, clioutput.Text("Use a dial override to reach the local listener. Keep the URL's HTTPS hostname."))
		if profile.Public {
			blocks = append(blocks, clioutput.Text("Opening the URL in a browser uses the public endpoint."))
		}
	case config.ProtocolPostgres:
		fields := []clioutput.Field{{Label: "Host", Value: profile.DatabaseHost()}}
		if profile.ConnectorHostname == "" {
			fields = append(fields, clioutput.Field{Label: "Host address", Value: profile.Host})
		}
		fields = append(fields,
			clioutput.Field{Label: "Port", Value: strconv.Itoa(profile.Port)},
			clioutput.Field{Label: "SSL mode", Value: "verify-full"},
			clioutput.Field{Label: "Root CA", Value: "system"},
			clioutput.Field{Label: "GSS encryption", Value: "disable"},
			clioutput.Field{Label: "Channel binding", Value: "disable"},
		)
		blocks = append(blocks, clioutput.Fields(fields...))
	case config.ProtocolMySQL:
		host := profile.ConnectorHostname
		if host == "" {
			host = profile.Host
			blocks = append(blocks, clioutput.Text("Dial the listener with the SDK mysql2 connection factory or a compatible driver. For a single Host field, use --loopback-host with local DNS."))
		}
		fields := []clioutput.Field{
			{Label: "Host", Value: host},
			{Label: "Port", Value: strconv.Itoa(profile.Port)},
			{Label: "SSL mode", Value: "VERIFY_IDENTITY"},
		}
		if profile.ConnectorHostname == "" {
			fields = append(fields, clioutput.Field{Label: "Verify TLS hostname", Value: profile.Hostname})
		}
		fields = append(fields, clioutput.Field{Label: "Server CA", Value: profile.ServerCAFile})
		blocks = append(blocks, clioutput.Fields(fields...))
	case config.ProtocolTCP:
		blocks = append(blocks, clioutput.Line("tnl verifies TLS for "+profile.Hostname+"."))
	}
	if kube := profile.Kubeconfig; kube != nil {
		if kube.Namespace != "" {
			blocks = append(blocks, clioutput.Line("Namespace: "+kube.Namespace))
		}
		if kube.Qualified {
			blocks = append(blocks, clioutput.Text("The context name includes a suffix because the original name is in use."))
		}
	}
	return writeResult(output, blocks...)
}
