package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	controlproxy "github.com/madebyentropy/tnl/internal/control/proxy"
	"github.com/madebyentropy/tnl/internal/failure"
)

func TestExplicitSettingsRejectUnusedRolesFromEverySource(t *testing.T) {
	base := []string{"--role=ingress", "--control-hostname=control.example.test", "--enrollment-credential", testClusterSecret, "--forwarding-credential", testForwarding, "--ingress-id=ingress-1"}
	for _, flag := range []string{"relay-stream-capacity=10", "traffic-default-connections=1024", "ingress-lease-duration=30s", "service-certificate-workers=8"} {
		if _, err := Parse(append(append([]string{}, base...), "--"+flag)); err == nil {
			t.Fatal("accepted unused flag", flag)
		}
	}
	t.Setenv("TNLD_RELAY_STREAM_CAPACITY", "4096")
	if _, err := Parse(base); err == nil {
		t.Fatal("accepted an unused environment value equal to its default")
	}
}

func TestInspectRedactsSecretsAndExplainsSources(t *testing.T) {
	c := Config{Role: RoleControl, DatabaseURL: "postgres://secret", StorageKey: "private-key",
		OIDCClientSecret: "private-oidc", InitialAdministrators: []string{"private-subject"}}
	t.Setenv("TNLD_METRICS_LISTEN", "127.0.0.1:9091")
	values := Inspect(c, map[string]string{"database_url": "file", "metrics_listen": "flag"})
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"postgres://secret", "private-key", "private-oidc", "private-subject"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("inspection disclosed private configuration")
		}
	}
	if values["database_url"].Source != "file" || values["metrics_listen"].Source != "flag" {
		t.Fatal("inspection lost precedence", values)
	}
	if _, ok := values["relay_stream_capacity"]; ok {
		t.Fatal("inspection included an unused setting")
	}
}

func TestHostingMetadataDoesNotOverrideExplicitIdentity(t *testing.T) {
	t.Setenv("FLY_MACHINE_ID", "abc123")
	t.Setenv("FLY_APP_NAME", "actual-relay-app")
	c := validCertificateConfig(t, RoleRelay)
	c.RelayID, c.InternalRelayAddress = "relay-process-1", "10.0.0.4:9445"
	resolved, err := Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.RelayID != c.RelayID || resolved.InternalRelayAddress != c.InternalRelayAddress {
		t.Fatal("hosting metadata changed explicit process identity or forwarding address")
	}
	ingress := validCertificateConfig(t, RoleIngress)
	ingress.IngressID = "ingress-process-1"
	resolved, err = Resolve(ingress)
	if err != nil || resolved.IngressID != ingress.IngressID {
		t.Fatal("hosting metadata changed explicit ingress identity", err)
	}
}

func TestProxyModeConfiguration(t *testing.T) {
	for _, mode := range []string{"single-xff", "last-xff"} {
		t.Run(mode, func(t *testing.T) {
			c := validCertificateConfig(t, RoleControl)
			c.ControlProxyMode = controlproxy.Mode(mode)
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			values := Inspect(c, nil)
			if _, ok := values["control_proxy_mode"]; !ok {
				t.Fatal("inspection omitted the proxy mode")
			}
			for _, retired := range []string{"control_proxy_provider", "fly_machine_identity", "relay_id_prefix", "relay_quic_profile"} {
				if _, ok := values[retired]; ok {
					t.Fatal("inspection retained removed hosting setting", retired)
				}
			}
		})
	}
}

func TestEnrollmentCredentialsOnlyAppearRedactedOnTheirRole(t *testing.T) {
	for name, owner := range map[string]Role{
		"process_enrollment_file": RoleControl, "enrollment_credential": RoleRelay, "forwarding_credential": RoleIngress,
	} {
		for _, role := range []Role{RoleControl, RoleRelay, RoleIngress, RoleStandalone} {
			values := Inspect(Config{Role: role, ProcessEnrollmentFile: "private", EnrollmentCredential: "private", ForwardingCredential: "private"}, nil)
			v, found := values[name]
			if found != (role == owner || name == "forwarding_credential" && role == RoleRelay || name == "enrollment_credential" && role == RoleIngress) || found && v.Value != "[redacted]" {
				t.Fatalf("incorrect role or redaction for %s on %s", name, role)
			}
		}
	}
}

func TestSplitCredentialsRequiredAndDistinct(t *testing.T) {
	for _, tc := range []struct {
		name   string
		role   Role
		change func(*Config)
		reason failure.Reason
	}{
		{"missing inventory", RoleControl, func(c *Config) { c.ProcessEnrollmentFile = "" }, failure.ServerConfigInvalid},
		{"missing ingress enrollment credential", RoleIngress, func(c *Config) { c.EnrollmentCredential = "" }, failure.ServerClusterSecretInvalid},
		{"missing relay enrollment credential", RoleRelay, func(c *Config) { c.EnrollmentCredential = "" }, failure.ServerClusterSecretInvalid},
		{"missing forwarding credential", RoleIngress, func(c *Config) { c.ForwardingCredential = "" }, failure.ServerClusterSecretInvalid},
		{"shared forwarding and enrollment credential", RoleRelay, func(c *Config) { c.ForwardingCredential = c.EnrollmentCredential }, failure.ServerClusterSecretInvalid},
		{"previous forwarding matches enrollment", RoleRelay, func(c *Config) { c.ForwardingCredentialPrevious = c.EnrollmentCredential }, failure.ServerClusterSecretInvalid},
		{"shared forwarding and ingress enrollment credential", RoleIngress, func(c *Config) { c.ForwardingCredential = c.EnrollmentCredential }, failure.ServerClusterSecretInvalid},
		{"worker enrollment credential on control", RoleControl, func(c *Config) { c.EnrollmentCredential = testClusterSecret }, failure.ServerClusterSecretInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validCertificateConfig(t, tc.role)
			tc.change(&c)
			err := c.Validate()
			reason, def, ok := failure.Describe(err)
			if !ok || reason != tc.reason || def.Retry != failure.RetryAfterChange || errors.Unwrap(err) == nil {
				t.Fatalf("unexpected failure: %v", err)
			}
			message := failure.SafeMessage(err, failure.Unexpected)
			for _, token := range []string{testEnrollment, testForwarding, testClusterSecret} {
				if strings.Contains(message, token) {
					t.Fatal("diagnostic included a credential")
				}
			}
		})
	}
}

func TestRelayEnrollmentConfiguration(t *testing.T) {
	base := validCertificateConfig(t, RoleRelay)
	base.EnrollmentCredential = "private-service-enrollment-credential-abcdef0123456789"
	base.RelayConnectorAddress = "node-1.relay.example.test:443"
	base.RelayAddress = "relay.example.test:443"
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	if value := Inspect(base, nil)["enrollment_credential"]; value.Value != "[redacted]" {
		t.Fatal("enrollment configuration exposed its credential")
	}
	for name, mutate := range map[string]func(*Config){
		"missing enrollment credential": func(c *Config) { c.EnrollmentCredential = "" },
		"shared forwarding credential":  func(c *Config) { c.EnrollmentCredential = c.ForwardingCredential },
		"missing process endpoint":      func(c *Config) { c.RelayConnectorAddress = "" },
		"other service endpoint":        func(c *Config) { c.RelayConnectorAddress = "node-1.other.example.test:443" },
		"nested process endpoint":       func(c *Config) { c.RelayConnectorAddress = "deep.node-1.relay.example.test:443" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("invalid enrollment configuration accepted")
			}
		})
	}
	for _, role := range []Role{RoleControl, RoleIngress, RoleStandalone} {
		for _, setting := range []string{"relay_connector_address"} {
			if SettingApplies(setting, role) {
				t.Fatal("enrollment setting accepted by another role", setting, role)
			}
		}
	}
}

func TestRelayEntrypointConfiguration(t *testing.T) {
	c := validCertificateConfig(t, RoleControl)
	c.RelayEntrypoints = map[string]string{"aws:us-east-1": "relay.example.test:443"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []map[string]string{
		{"us-east-1": "relay.example.test:443"},
		{"aws:us-east-1": "https://relay.example.test"},
		{"aws:us-east-1": "relay.example.test:0"},
	} {
		c.RelayEntrypoints = invalid
		if err := c.Validate(); err == nil {
			t.Fatal("invalid relay entrypoint accepted", invalid)
		}
	}
	if SettingApplies("relay_entrypoint", RoleIngress) || SettingApplies("relay_entrypoint", RoleRelay) ||
		!SettingApplies("relay_entrypoint", RoleControl) || !SettingApplies("relay_entrypoint", RoleStandalone) {
		t.Fatal("relay discovery escaped its control owner")
	}
}

func TestRelayEntrypointNames(t *testing.T) {
	base := []string{"--role=control", "--database-url=postgres://localhost/tnl"}
	for _, source := range []string{"flag", "environment"} {
		t.Run(source, func(t *testing.T) {
			var args []string
			if source == "flag" {
				args = append(args, "--relay-entrypoint=aws:us-east-1=relay.example.test:8443")
			} else {
				t.Setenv("TNLD_RELAY_ENTRYPOINTS", "aws:us-east-1=relay.example.test:8443")
			}
			c := validCertificateConfig(t, RoleControl, args...)
			if c.RelayEntrypoints["aws:us-east-1"] != "relay.example.test:8443" {
				t.Fatal("relay entrypoint was not preserved", c.RelayEntrypoints)
			}
			if _, exists := Inspect(c, nil)["regional_relay"]; exists {
				t.Fatal("old configuration name is still exposed")
			}
		})
	}
	if _, err := Parse(append(base, "--regional-relay=aws:us-east-1=relay.example.test:443")); err == nil {
		t.Fatal("accepted removed flag")
	}
	t.Setenv("TNLD_REGIONAL_RELAYS", "aws:us-east-1=relay.example.test:443")
	if _, err := Parse(base); err == nil || !strings.Contains(err.Error(), "TNLD_RELAY_ENTRYPOINTS") {
		t.Fatal("removed environment setting needs a migration error", err)
	}
}

func TestPublisherConnectionStreamLimit(t *testing.T) {
	base := []string{"--role=relay", "--control-hostname=control.example.test", "--enrollment-credential", testEnrollment, "--relay-connector-address=relay.example.test:443", "--forwarding-credential", testForwarding,
		"--relay-service-id=relay-a", "--relay-id=relay-a-1", "--relay-address=relay.example.test:443", "--internal-relay-address=relay.internal:9445"}
	c, err := Parse(append(append([]string{}, base...), "--publisher-connection-stream-limit=123"))
	if err != nil || c.PublisherConnectionStreamLimit != 123 || c.RelayQUICConfig().Config.MaxIncomingStreams != 123 {
		t.Fatal("transport limit", c.PublisherConnectionStreamLimit, err)
	}
	if _, err := Parse(append(append([]string{}, base...), "--quic-max-incoming-streams=123")); err == nil {
		t.Fatal("accepted the removed QUIC-named stream setting")
	}
	for _, value := range []string{"0", "-2"} {
		if _, err := Parse(append(append([]string{}, base...), "--publisher-connection-stream-limit="+value)); err == nil {
			t.Fatal("accepted an invalid stream limit", value)
		}
	}
	t.Setenv("TNLD_PUBLISHER_CONNECTION_STREAM_LIMIT", "321")
	fromEnvironment, err := Parse(base)
	if err != nil || fromEnvironment.PublisherConnectionStreamLimit != 321 {
		t.Fatal("stream limit environment override", fromEnvironment.PublisherConnectionStreamLimit, err)
	}
	if inspected := Inspect(fromEnvironment, nil)["publisher_connection_stream_limit"]; inspected.Value != int64(321) || inspected.Source != "environment" {
		t.Fatal("stream limit inspection lost its environment source", inspected)
	}
	fromFlag, err := Parse(append(append([]string{}, base...), "--publisher-connection-stream-limit=456"))
	if err != nil || fromFlag.PublisherConnectionStreamLimit != 456 {
		t.Fatal("stream limit flag precedence", fromFlag.PublisherConnectionStreamLimit, err)
	}
	if inspected := Inspect(fromFlag, map[string]string{"publisher_connection_stream_limit": "flag"})["publisher_connection_stream_limit"]; inspected.Value != int64(456) || inspected.Source != "flag" {
		t.Fatal("stream limit inspection lost its flag source", inspected)
	}
}
