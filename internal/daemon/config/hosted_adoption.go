package config

import (
	"errors"
	"strings"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

func (c Config) validateHostedAdoption() error {
	invalid := func() error {
		return failure.Wrap("configure hosted adoption", failure.ServerConfigInvalid,
			errors.New("hosted adoption requires control, an OIDC issuer, and unique bounded exclusions"))
	}
	configured := c.HostedAdoptionEnabled || len(c.HostedAdoptionExcludedSubjects)+len(c.HostedAdoptionExcludedTeams)+len(c.HostedAdoptionExcludedPublishers) > 0
	if configured && (!c.Role.RunsControl() || c.OIDCIssuer == "") {
		return invalid()
	}
	for _, group := range []struct {
		values []string
		prefix string
	}{
		{c.HostedAdoptionExcludedSubjects, ""},
		{c.HostedAdoptionExcludedTeams, opaqueid.TeamPrefix},
		{c.HostedAdoptionExcludedPublishers, opaqueid.PublisherIdentityPrefix},
	} {
		if len(group.values) > 256 {
			return invalid()
		}
		seen := make(map[string]bool, len(group.values))
		for _, value := range group.values {
			if value == "" || len(value) > 256 || strings.TrimSpace(value) != value || strings.ContainsAny(value, ",\r\n") ||
				seen[value] || group.prefix != "" && !opaqueid.Valid(value, group.prefix) {
				return invalid()
			}
			seen[value] = true
		}
	}
	return nil
}
