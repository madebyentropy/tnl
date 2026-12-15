package config

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/madebyentropy/tnl/internal/failure"
)

// SettingApplies describes ownership, independently of the source of a value.
func SettingApplies(name string, role Role) bool {
	switch {
	case name == "role" || name == "metrics_listen" || name == "region" || name == "drain_timeout":
		return true
	case name == "control_hostname" || name == "private_control_address":
		return role == RoleIngress || role == RoleRelay
	case name == "process_enrollment_file":
		return role == RoleControl
	case name == "ingress_entrypoint" || name == "relay_entrypoint":
		return role.RunsControl()
	case name == "enrollment_credential":
		return role == RoleIngress || role == RoleRelay
	case name == "relay_connector_address":
		return role == RoleRelay
	case name == "allow_classical_relay_tls":
		return role.RunsRelay()
	case name == "forwarding_credential":
		return role == RoleIngress || role == RoleRelay
	case name == "forwarding_credential_previous":
		return role == RoleRelay
	case name == "service_port_ranges":
		return role.RunsControl() || role.RunsIngress()
	case name == "ingress_ipv4_address" || name == "ingress_ipv6_address" ||
		name == "ingress_lease_duration" || name == "relay_lease_duration":
		return role.RunsControl()
	case name == "lease_renewal_interval" || name == "control_retry_interval":
		return role.RunsIngress() || role.RunsRelay()
	case strings.HasPrefix(name, "standalone_"):
		return role == RoleStandalone
	case name == "path_selection" || name == "visitor_connection_limit" || name == "client_hello_connection_limit" ||
		name == "require_proxy_header" || strings.HasPrefix(name, "pending_") ||
		strings.HasPrefix(name, "ingress_") || strings.HasPrefix(name, "traffic_source_") ||
		strings.HasPrefix(name, "traffic_process_"):
		return role.RunsIngress()
	case strings.HasPrefix(name, "relay_") || strings.HasPrefix(name, "internal_relay_") ||
		strings.HasPrefix(name, "quic_") || name == "publisher_connection_limit" ||
		name == "publisher_connection_stream_limit":
		return role.RunsRelay()
	default:
		return role.RunsControl()
	}
}

// ResolveExplicit rejects ineffective settings, including file and environment
// values explicitly equal to a default. defaults for unused roles are harmless.
func ResolveExplicit(c Config, supplied map[string]bool) (Config, error) {
	_, relayEnvironment := os.LookupEnv("TNLD_INGRESS_RELAY_CONNECTION_LIMIT")
	if (supplied["ingress_relay_connection_limit"] || relayEnvironment) && c.IngressRelayConnectionLimit <= 0 {
		return Config{}, failure.Wrap("validate ingress relay connection limit", failure.ServerConfigInvalid,
			fmt.Errorf("ingress relay connection limit must be positive"))
	}
	_, peerEnvironment := os.LookupEnv("TNLD_INGRESS_PEER_LIMIT")
	if (supplied["ingress_peer_limit"] || peerEnvironment) && c.IngressPeerLimit <= 0 {
		return Config{}, failure.Wrap("validate ingress peer limit", failure.ServerConfigInvalid,
			fmt.Errorf("ingress peer limit must be positive"))
	}
	if _, present := os.LookupEnv("TNLD_REGIONAL_RELAYS"); present {
		return Config{}, failure.Wrap("validate relay entrypoints", failure.ServerConfigInvalid,
			fmt.Errorf("use TNLD_RELAY_ENTRYPOINTS instead of TNLD_REGIONAL_RELAYS"))
	}
	_, streamEnvironment := os.LookupEnv("TNLD_PUBLISHER_CONNECTION_STREAM_LIMIT")
	if (supplied["publisher_connection_stream_limit"] || streamEnvironment) &&
		c.PublisherConnectionStreamLimit != -1 && c.PublisherConnectionStreamLimit <= 0 {
		return Config{}, failure.Wrap("validate publisher connection stream limit", failure.ServerConfigInvalid,
			fmt.Errorf("publisher connection stream limit must be positive or -1"))
	}
	typ := reflect.TypeFor[Config]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		name := strings.ReplaceAll(field.Tag.Get("name"), "-", "_")
		_, environment := os.LookupEnv(field.Tag.Get("env"))
		if (supplied[name] || environment) && !SettingApplies(name, c.Role) {
			return Config{}, failure.Wrap(failure.Operation("validate setting ownership "+field.Tag.Get("env")),
				failure.ServerConfigInvalid, fmt.Errorf("%s is not used by role %s", name, c.Role))
		}
	}
	return Resolve(c)
}

type SettingValue struct {
	Value  any    `json:"value"`
	Source string `json:"source"`
}

// Inspect never returns credential material, identity seeds, or configured
// paths to private keys. values are keyed by the same names as static files.
func Inspect(c Config, sources map[string]string) map[string]SettingValue {
	result := map[string]SettingValue{}
	typ, value := reflect.TypeFor[Config](), reflect.ValueOf(c)
	private := []string{"database_url", "forwarding_credential_previous",
		"storage_key", "storage_key_previous", "web_service_secret", "webhook_secret",
		"oidc_client_secret", "oidc_admission_file", "initial_administrator",
		"initial_team_owner", "default_team_member", "private_control_tls_private_key_file",
		"control_tls_private_key_file", "relay_tls_private_key_file", "ingress_tls_private_key_file",
		"process_enrollment_file", "enrollment_credential", "forwarding_credential"}
	for i := range typ.NumField() {
		field := typ.Field(i)
		name := strings.ReplaceAll(field.Tag.Get("name"), "-", "_")
		if !SettingApplies(name, c.Role) {
			continue
		}
		source := sources[name]
		if _, ok := os.LookupEnv(field.Tag.Get("env")); ok {
			source = "environment"
		}
		if sources[name] == "flag" {
			source = "flag"
		}
		if source == "" {
			source = "default"
			if field.Tag.Get("default") == "-1" {
				source = "automatic"
			}
			if field.Tag.Get("default") == "" && !value.Field(i).IsZero() &&
				name != "ingress_peer_limit" && name != "ingress_relay_connection_limit" {
				source = "derived"
			}
		}
		v := value.Field(i).Interface()
		if name == "service_port_ranges" && c.ServicePortRanges == nil {
			if c.Role == RoleIngress {
				source = "control"
			} else {
				v, source = []string{"20000-20015"}, "default"
			}
		}
		if slices.Contains(private, name) {
			v = "[redacted]"
		}
		result[name] = SettingValue{Value: v, Source: source}
	}
	return result
}
