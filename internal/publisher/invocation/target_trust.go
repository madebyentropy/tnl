package invocation

import (
	"context"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
	publisherproxy "github.com/madebyentropy/tnl/internal/publisher/proxy"
)

func configuredTargetOptions(ctx context.Context, project clientproject.Project, service, address string) (publisherproxy.TargetOptions, error) {
	options := publisherproxy.TargetOptions{Security: config.ServiceTargetSecurity(project.Config.Services[service])}
	trust, err := project.CaptureServiceTrust(ctx, service, address)
	if err != nil || trust == nil {
		return options, err
	}
	tls, err := trust.Verifier()
	if err != nil {
		return publisherproxy.TargetOptions{}, err
	}
	options.RootCAs, options.ServerName = tls.RootCAs, tls.ServerName
	return options, nil
}
