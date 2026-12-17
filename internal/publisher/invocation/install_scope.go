package invocation

import (
	"context"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/team"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// resolve through the operator's team and project. a previous publication in
// this checkout, or one with the same label elsewhere, cannot select a job.
func installedLocalService(ctx context.Context, control *clientcontrol.Client, selected LocalService) (controlv1.Service, error) {
	effective, err := selected.Project.EffectiveService(selected.Name)
	if err != nil {
		return controlv1.Service{}, err
	}
	var domain authorityv1.Domain
	hostname := ""
	if effective.Hostname != nil {
		hostname = *effective.Hostname
		domain, err = team.ReadyDomainForHostname(selected.Team.domains, hostname)
	} else {
		name := selected.Domain
		if name == "" && effective.Domain != nil {
			name = *effective.Domain
		}
		domain, err = selected.Team.Context().ReadyDomain(name)
	}
	if err != nil {
		return controlv1.Service{}, failure.Wrap("select configured service", failure.InstalledServiceIdentityUnavailable, err)
	}
	realized, err := RealizeLocalService(ctx, control, selected)
	if err != nil {
		return controlv1.Service{}, err
	}
	service, err := control.GetService(ctx, realized.ServiceId)
	if err != nil {
		return controlv1.Service{}, err
	}
	if !matchesInstallation(service, selected, realized.ServiceId, domain.Id, hostname, config.Protocol(effective.Service)) {
		return controlv1.Service{}, installedjobs.ErrScope
	}
	return service, nil
}

func matchesInstallation(service controlv1.Service, selected LocalService, id, domain, hostname, protocol string) bool {
	source := selected.Project.LocalPublicationIdentity()
	return service.Id == id && service.Enabled && !service.Ephemeral && service.TeamId == selected.Team.team.Id &&
		service.DomainId != nil && *service.DomainId == domain && string(service.Protocol) == protocol &&
		service.Endpoint != nil && (hostname == "" || service.Endpoint.Hostname == hostname) &&
		service.Source != nil && service.Source.ProjectKey == source.Key && service.Source.SourceFingerprint == source.Fingerprint &&
		service.Source.WorktreeKey == selected.Project.LocalWorktreeKey() && service.Source.Service == selected.Name
}
