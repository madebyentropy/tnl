package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/region"
)

// a service can be absent from an environment. where it exists, its name
// always refers to the same application protocol.
type Project struct {
	Name             *string                       `json:"name,omitempty" yaml:"name,omitempty"`
	Server           *string                       `json:"server,omitempty" yaml:"server,omitempty"`
	Team             *string                       `json:"team,omitempty" yaml:"team,omitempty"`
	PreferredRegions []string                      `json:"preferred_regions,omitempty" yaml:"preferred_regions,omitempty" jsonschema:"maxItems=512,uniqueItems=true" jsonschema_description:"Ordered relay provider:region preferences for local project publications, including SDK previews. Explicit preferences override automatic latency measurements. Nearby capacity is a fallback, not a provider restriction."`
	PathSelection    *pathselection.Mode           `json:"path_selection,omitempty" yaml:"path_selection,omitempty" jsonschema:"enum=auto,enum=prefer-direct" jsonschema_description:"Outgoing packet delivery: auto uses sustained path quality; prefer-direct keeps healthy direct UDP ahead of relays. Both retain health checks and failure recovery. Defaults to auto."`
	Naming           string                        `json:"naming,omitempty" yaml:"naming,omitempty" jsonschema:"enum=opaque" jsonschema_description:"Use opaque hosted addresses for new public HTTP development services."`
	Feedback         *bool                         `json:"feedback,omitempty" yaml:"feedback,omitempty"`
	OAuth            bool                          `json:"oauth,omitempty" yaml:"oauth,omitempty"`
	Inspection       *Inspection                   `json:"inspection,omitempty" yaml:"inspection,omitempty"`
	Environments     map[string]Environment        `json:"environments,omitempty" yaml:"environments,omitempty"`
	Webhooks         map[string]Webhook            `json:"webhooks,omitempty" yaml:"webhooks,omitempty"`
	Aliases          map[string]Alias              `json:"aliases,omitempty" yaml:"aliases,omitempty"`
	Workloads        map[string]DeploymentWorkload `json:"workloads,omitempty" yaml:"workloads,omitempty"`
}

type Environment struct {
	Via              *string            `json:"via,omitempty" yaml:"via,omitempty"`
	PreferredRegions []string           `json:"preferred_regions,omitempty" yaml:"preferred_regions,omitempty" jsonschema:"maxItems=512,uniqueItems=true"`
	Description      *string            `json:"description,omitempty" yaml:"description,omitempty"`
	Domain           *string            `json:"domain,omitempty" yaml:"domain,omitempty"`
	Services         map[string]Binding `json:"services,omitempty" yaml:"services,omitempty"`
}

type Binding struct {
	HTTP               *ProtocolTarget `json:"http,omitempty" yaml:"http,omitempty"`
	TCP                *ProtocolTarget `json:"tcp,omitempty" yaml:"tcp,omitempty"`
	Postgres           *ProtocolTarget `json:"postgres,omitempty" yaml:"postgres,omitempty"`
	MySQL              *ProtocolTarget `json:"mysql,omitempty" yaml:"mysql,omitempty"`
	Kubernetes         *ProtocolTarget `json:"kubernetes,omitempty" yaml:"kubernetes,omitempty"`
	Name               *string         `json:"name,omitempty" yaml:"name,omitempty" jsonschema_description:"Saved endpoint label; defaults to the logical service key."`
	Access             *string         `json:"access,omitempty" yaml:"access,omitempty"`
	Public             *bool           `json:"public,omitempty" yaml:"public,omitempty" jsonschema_description:"Add public endpoint access for this service binding. Visitor access remains separate; false keeps connector access only."`
	Inspection         *Inspection     `json:"inspection,omitempty" yaml:"inspection,omitempty"`
	Hostname           *string         `json:"hostname,omitempty" yaml:"hostname,omitempty"`
	PublisherAddresses bool            `json:"publisher_addresses,omitempty" yaml:"publisher_addresses,omitempty"`
	Domain             *string         `json:"domain,omitempty" yaml:"domain,omitempty"`
	Ephemeral          *bool           `json:"ephemeral,omitempty" yaml:"ephemeral,omitempty"`
	RequirePostQuantum *bool           `json:"require_post_quantum,omitempty" yaml:"require_post_quantum,omitempty" jsonschema:"default=true" jsonschema_description:"Require hybrid post-quantum key agreement for visitor TLS. Defaults to true; false explicitly permits classical visitor TLS. Independent of target TLS."`
	Traffic            *TrafficLimits  `json:"traffic,omitempty" yaml:"traffic,omitempty"`
}

type DeploymentWorkload struct {
	Deployment string `json:"environment" yaml:"environment" jsonschema:"required" jsonschema_description:"Environment whose services this provider identity may access."`
	Workload   `yaml:",inline"`
}

// ValidPublisherCertificateScope checks the shape, not ownership, of the
// dedicated DNS subtree requested for one public HTTP deployment binding.
func ValidPublisherCertificateScope(hostname, aliasParent, scope string) bool {
	return scope == aliasParent && scope == "publishers."+hostname && naming.ValidGeneratedHostnameParent(scope)
}

// an exact hostname cannot shadow any part of a publisher address subtree.
func PublisherAddressConflict(hostname string, parents map[string]bool) bool {
	for host := hostname; host != ""; {
		if parents[host] {
			return true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}

func (b Binding) target() (string, *ProtocolTarget, error) {
	var protocol string
	var target *ProtocolTarget
	for _, option := range []struct {
		name  string
		value *ProtocolTarget
	}{{"http", b.HTTP}, {"tcp", b.TCP}, {"postgres", b.Postgres}, {"mysql", b.MySQL}, {"kubernetes", b.Kubernetes}} {
		if option.value == nil {
			continue
		}
		if target != nil {
			return "", nil, fmt.Errorf("choose one protocol, got %s and %s", protocol, option.name)
		}
		protocol, target = option.name, option.value
	}
	if target == nil {
		return "", nil, errors.New("choose one protocol: http, tcp, postgres, mysql or kubernetes")
	}
	return protocol, target, nil
}

// ServiceProtocols derives the project-wide registry offline, including
// services that are absent from the currently selected environment.
func (project Project) ServiceProtocols() (map[string]string, error) {
	protocols, origins := map[string]string{}, map[string]string{}
	for _, env := range slices.Sorted(maps.Keys(project.Environments)) {
		services := project.Environments[env].Services
		for _, name := range slices.Sorted(maps.Keys(services)) {
			protocol, _, err := services[name].target()
			if err != nil {
				return nil, fmt.Errorf("environments.%s.services.%s: %w", env, name, err)
			}
			if previous, ok := protocols[name]; ok && previous != protocol {
				return nil, fmt.Errorf("service %q uses %s in %s and %s in %s; use one protocol across environments", name, previous, origins[name], protocol, env)
			}
			protocols[name], origins[name] = protocol, env
		}
	}
	return protocols, nil
}

func ValidateProject(project Project) error {
	if _, err := region.Preferences(project.PreferredRegions); err != nil {
		return fmt.Errorf("preferred_regions: %w", err)
	}
	if _, err := project.ServiceProtocols(); err != nil {
		return err
	}
	for name, policy := range project.Workloads {
		if policy.Deployment == "local" || !naming.ValidServiceName(policy.Deployment) {
			return fmt.Errorf("workloads.%s.environment must select a remote environment", name)
		}
		if _, found := project.Environments[policy.Deployment]; !found {
			return fmt.Errorf("workloads.%s.environment is not configured", name)
		}
	}
	names := slices.Sorted(maps.Keys(project.Environments))
	if _, exists := project.Environments["local"]; !exists {
		names = append(names, "local")
	}
	for _, name := range names {
		if !naming.ValidServiceName(name) {
			return errors.New("environment names must be lowercase DNS labels")
		}
		resolved, err := resolveProjectDeployment(project, name)
		if err != nil {
			return err
		}
		if err := ValidateTNL(resolved); err != nil {
			return fmt.Errorf("environments.%s: %w", name, err)
		}
	}
	return nil
}

func ResolveDeployment(project Project, name string) (TNL, error) {
	if err := ValidateProject(project); err != nil {
		return TNL{}, err
	}
	if name == "" {
		name = "local"
	}
	if name != "local" {
		if _, found := project.Environments[name]; !found {
			return TNL{}, fmt.Errorf("environment %q is not configured", name)
		}
	}
	return resolveProjectDeployment(project, name)
}

func resolveProjectDeployment(project Project, name string) (TNL, error) {
	deployment := project.Environments[name]
	resolved := TNL{Name: project.Name, Server: project.Server, Team: project.Team, PathSelection: project.PathSelection, Services: Services{}, Deployment: name, Workloads: map[string]Workload{}}
	if name == "local" {
		if deployment.Via != nil {
			return TNL{}, errors.New("environments.local cannot use an integration; omit via")
		}
		selected := project.PreferredRegions
		if len(deployment.PreferredRegions) != 0 {
			selected = deployment.PreferredRegions
		}
		preferences, err := region.Preferences(selected)
		if err != nil {
			return TNL{}, fmt.Errorf("preferred_regions: %w", err)
		}
		resolved.PreferredRegions = preferences
		if deployment.Description != nil || deployment.Domain != nil {
			return TNL{}, errors.New("local is client-side selection and has no server domain or description")
		}
		resolved.Feedback, resolved.OAuth, resolved.Inspection = project.Feedback, project.OAuth, project.Inspection
		resolved.Naming = project.Naming
		resolved.Webhooks, resolved.Aliases = project.Webhooks, project.Aliases
	} else {
		if deployment.Via == nil || !naming.ValidServiceName(*deployment.Via) {
			return TNL{}, fmt.Errorf("environments.%s.via must name an integration", name)
		}
		resolved.Via = *deployment.Via
		preferences, err := region.Preferences(deployment.PreferredRegions)
		if err != nil {
			return TNL{}, fmt.Errorf("environments.%s.preferred_regions: %w", name, err)
		}
		resolved.DeploymentSettings = DeploymentSettings{Description: deployment.Description, Domain: deployment.Domain, PreferredRegions: preferences}
		resolved.PreferredRegions = slices.Clone(preferences)
	}
	for _, key := range slices.Sorted(maps.Keys(deployment.Services)) {
		service, err := deployment.Services[key].resolve()
		if err != nil {
			return TNL{}, fmt.Errorf("environments.%s.services.%s: %w", name, key, err)
		}
		resolved.Services[key] = service
	}
	for policy, entry := range project.Workloads {
		if entry.Deployment == name {
			resolved.Workloads[policy] = entry.Workload
		}
	}
	return resolved, nil
}
