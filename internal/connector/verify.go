package connector

import (
	"context"
	"time"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
	connectorsession "github.com/madebyentropy/tnl/internal/connector/session"
	"github.com/madebyentropy/tnl/internal/failure"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
)

// Verify uses the signed-in visitor's connector access, including on-demand
// activation. an environment check must never fall back to inventory by name.
func (s *Session) Verify(ctx context.Context, project clientproject.Project, name, publisher string) (string, error) {
	key, err := ConfiguredService(project, name)
	if err != nil {
		return "", err
	}
	if key == "" || key != name || config.SelectedDeployment(project.Config) == "local" {
		return "", publisherCLIError("select a service in a remote environment")
	}
	mode, err := clientproject.ResolvePathSelection("", project.Config)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	member, err := s.currentMembership(ctx)
	if err != nil {
		return "", err
	}
	service, err := Select(ctx, s.authenticated.Control, project, name, member.TeamId)
	if err != nil {
		return "", err
	}
	if err := ValidateService(service); err != nil {
		return "", err
	}
	settings, err := connectConfiguration(ctx, s, installedjobs.Job{
		ServiceID: service.Id, IdentityID: s.identity.Identity.Id, Publisher: publisher,
		Protocol: config.ProtocolName(service.Protocol), TrustRevision: service.TrustRevision,
		Endpoint: service.Endpoint, PathSelection: mode,
	})
	if err != nil {
		return "", err
	}
	err = connectorsession.VerifyVisitorTLS(ctx, service, settings)
	if reason, ok := failure.ReasonOf(err); err != nil && !ok {
		err = failure.Wrap("verify service connection", failure.ConnectionUnavailable, err)
	} else if reason == failure.ServerDenied {
		err = failure.Wrap("authorize service connection", failure.ConnectAccessRequired, err)
	}
	return service.Endpoint.Hostname, err
}
