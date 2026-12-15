package config

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/failure"
)

func TestPublicControlTLSSettings(t *testing.T) {
	for _, role := range []Role{RoleIngress, RoleRelay} {
		cfg := validCertificateConfig(t, role)
		cfg.PublicControlKeyFile = "private.key"
		if reason, _ := failure.ReasonOf(cfg.Validate()); reason != failure.ServerConfigInvalid {
			t.Fatalf("%s accepted a public control key", role)
		}
	}
	for _, role := range []Role{RoleControl, RoleStandalone} {
		cfg := validCertificateConfig(t, role)
		cfg.ControlProxyMode = "direct-tls"
		cfg.Route53ServerZoneID = "ZSERVER"
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		cfg.PublicControlCertificateFile, cfg.PublicControlKeyFile = "public.crt", "private.key"
		cfg.ControlProxyMode = "proxy-v2"
		cfg.ControlHTTPListen = "127.0.0.1:8081"
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if Inspect(cfg, nil)["control_tls_private_key_file"].Value == cfg.PublicControlKeyFile {
			t.Fatal("key path leaked")
		}
		for _, change := range []func(*Config){
			func(c *Config) { c.PublicControlKeyFile = "" },
			func(c *Config) { c.ControlTrustedProxies = []string{"0.0.0.0/0"} },
			func(c *Config) { c.ControlProxyMode = "last-xff" },
			func(c *Config) {
				c.PublicControlKeyFile, c.PublicControlCertificateFile, c.Route53ServerZoneID = "", "", ""
			},
		} {
			bad := cfg
			change(&bad)
			err := bad.Validate()
			if reason, _ := failure.ReasonOf(err); reason != failure.ServerConfigInvalid {
				t.Fatalf("expected invalid config, got %v", err)
			}
		}
	}
}
