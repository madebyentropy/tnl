package config

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
)

func TestIngressPathSelectionDefaultOverridesAndOwnership(t *testing.T) {
	base := []string{"--role=ingress", "--control-hostname=control.example.test", "--enrollment-credential", testClusterSecret, "--forwarding-credential", testForwarding, "--ingress-id=ingress-1"}
	config, err := Parse(base)
	if err != nil || config.PathSelection != pathselection.Auto || config.IngressPeerConnectionLimit != 64 {
		t.Fatal("ingress defaults", config.PathSelection, config.IngressPeerConnectionLimit, err)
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
	for _, flag := range []string{"--path-selection=direct-first", "--ingress-peer-connection-limit=0", "--ingress-peer-connection-limit=-1", "--ingress-peer-listen=invalid"} {
		if _, err := Parse(append(append([]string{}, base...), flag)); err == nil {
			t.Fatal("invalid ingress peer setting was accepted", flag)
		}
	}
	for _, role := range []Role{RoleIngress, RoleStandalone, RoleControl, RoleRelay} {
		if SettingApplies("path_selection", role) != role.RunsIngress() {
			t.Fatal("peer policy belongs only to ingress", role)
		}
	}
}
