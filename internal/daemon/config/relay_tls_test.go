package config

import "testing"

func TestAllowClassicalRelayTLSDefaultsSourcesAndOwnership(t *testing.T) {
	for _, role := range []Role{RoleRelay, RoleStandalone} {
		t.Run(string(role), func(t *testing.T) {
			base := validCertificateConfig(t, role)
			if base.AllowClassicalRelayTLS {
				t.Fatal("public relay WSS did not default to hybrid-only")
			}
			setting := Inspect(base, nil)["allow_classical_relay_tls"]
			if setting.Value != false || setting.Source != "default" {
				t.Fatal("inspection lost the strict default", setting)
			}
			t.Setenv("TNLD_ALLOW_CLASSICAL_RELAY_TLS", "true")
			if !validCertificateConfig(t, role).AllowClassicalRelayTLS {
				t.Fatal("environment compatibility exception was ignored")
			}
			disabled := validCertificateConfig(t, role, "--allow-classical-relay-tls=false")
			if disabled.AllowClassicalRelayTLS {
				t.Fatal("explicit strict flag did not override the environment")
			}
			setting = Inspect(disabled, map[string]string{"allow_classical_relay_tls": "flag"})["allow_classical_relay_tls"]
			if setting.Value != false || setting.Source != "flag" {
				t.Fatal("inspection lost explicit strict flag precedence", setting)
			}
			t.Setenv("TNLD_ALLOW_CLASSICAL_RELAY_TLS", "false")
			if !validCertificateConfig(t, role, "--allow-classical-relay-tls").AllowClassicalRelayTLS {
				t.Fatal("flag compatibility exception was ignored")
			}
		})
	}
	for _, role := range []Role{RoleControl, RoleIngress} {
		t.Run(string(role), func(t *testing.T) {
			base := validCertificateConfig(t, role)
			if _, ok := Inspect(base, nil)["allow_classical_relay_tls"]; ok {
				t.Fatal("another role exposed the public WSS setting")
			}
			for _, enabled := range []bool{false, true} {
				base.AllowClassicalRelayTLS = enabled
				if _, err := ResolveExplicit(base, map[string]bool{"allow_classical_relay_tls": true}); err == nil {
					t.Fatal("another role accepted an explicit relay exception")
				}
			}
			t.Setenv("TNLD_ALLOW_CLASSICAL_RELAY_TLS", "false")
			if _, err := ResolveExplicit(base, nil); err == nil {
				t.Fatal("another role accepted an explicit relay environment setting")
			}
		})
	}
}
