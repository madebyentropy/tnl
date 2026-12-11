package config

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
)

func TestIngressPathSelectionDefaultOverridesAndOwnership(t *testing.T) {
	base := []string{"--role=ingress", "--control-hostname=control.example.test", "--enrollment-credential", testClusterSecret, "--forwarding-credential", testForwarding, "--ingress-id=ingress-1"}
	config, err := Parse(base)
	if err != nil || config.PathSelection != pathselection.Auto || config.IngressPeerLimit != 128 || config.IngressRelayConnectionLimit != 256 {
		t.Fatal("ingress defaults", config.PathSelection, config.IngressPeerLimit, err)
	}
	t.Setenv("TNLD_PATH_SELECTION", "prefer-direct")
	config, err = Parse(base)
	if err != nil || config.PathSelection != pathselection.PreferDirect {
		t.Fatal("ingress environment", err)
	}
	config, err = Parse(append(append([]string{}, base...), "--path-selection=auto", "--ingress-peer-listen=127.0.0.1:0"))
	if err != nil || config.PathSelection != pathselection.Auto || config.IngressPeerListen != "127.0.0.1:0" {
		t.Fatal("ingress explicit override", err)
	}
	for _, flag := range []string{"--path-selection=direct-first", "--ingress-peer-limit=0", "--ingress-peer-limit=-1", "--ingress-relay-connection-limit=0", "--ingress-relay-connection-limit=-1", "--ingress-peer-listen=invalid"} {
		if _, err := Parse(append(append([]string{}, base...), flag)); err == nil {
			t.Fatal("invalid ingress peer setting was accepted", flag)
		}
	}
	t.Setenv("TNLD_INGRESS_PEER_LIMIT", "9")
	t.Setenv("TNLD_INGRESS_RELAY_CONNECTION_LIMIT", "18")
	config, err = Parse(base)
	if err != nil || config.IngressPeerLimit != 9 || config.IngressRelayConnectionLimit != 18 {
		t.Fatal("ingress peer budget environment", err)
	}
	config, err = Parse(append(append([]string{}, base...), "--ingress-peer-limit=12", "--ingress-relay-connection-limit=24"))
	if err != nil || config.IngressPeerLimit != 12 || config.IngressRelayConnectionLimit != 24 {
		t.Fatal("ingress peer budget override", err)
	}
	for _, role := range []Role{RoleIngress, RoleStandalone, RoleControl, RoleRelay} {
		for _, setting := range []string{"path_selection", "ingress_peer_limit", "ingress_relay_connection_limit"} {
			if SettingApplies(setting, role) != role.RunsIngress() {
				t.Fatal("peer policy belongs only to ingress", setting, role)
			}
		}
	}
}

func TestIngressBudgetExplicitSourcesAndResolvedDefaults(t *testing.T) {
	base := []string{"--role=ingress", "--control-hostname=control.example.test", "--enrollment-credential", testClusterSecret, "--forwarding-credential", testForwarding, "--ingress-id=ingress-1"}
	for _, setting := range []struct {
		name, environment string
		set               func(*Config, int)
	}{
		{"ingress_peer_limit", "TNLD_INGRESS_PEER_LIMIT", func(c *Config, n int) { c.IngressPeerLimit = n }},
		{"ingress_relay_connection_limit", "TNLD_INGRESS_RELAY_CONNECTION_LIMIT", func(c *Config, n int) { c.IngressRelayConnectionLimit = n }},
	} {
		t.Run(setting.name, func(t *testing.T) {
			c, err := Parse(base)
			if err != nil {
				t.Fatal(err)
			}
			if got := Inspect(c, nil)[setting.name].Source; got != "default" {
				t.Fatal("default source", got)
			}
			setting.set(&c, 0)
			if _, err := ResolveExplicit(c, map[string]bool{setting.name: true}); err == nil {
				t.Fatal("explicit file zero accepted")
			}
			setting.set(&c, 1)
			if _, err := ResolveExplicit(c, map[string]bool{setting.name: true}); err != nil {
				t.Fatal("minimum positive file value rejected", err)
			}
			t.Setenv(setting.environment, "0")
			if _, err := Parse(base); err == nil {
				t.Fatal("explicit environment zero accepted")
			}
		})
	}
}
