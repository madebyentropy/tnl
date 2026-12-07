package config

import "testing"

func TestIngressRTTConfigurationIsExplicitAndScoped(t *testing.T) {
	valid := Config{Role: RoleIngress, IngressRTTURL: "https://ingress.example.test", IngressRTTConnectionLimit: 64, IngressRTTSourceConnectionLimit: 4}
	if err := valid.validateIngressRTT(); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"http://ingress.example.test", "https://user:secret@ingress.example.test", "https://ingress.example.test/", "https://ingress.example.test/path", "https://ingress.example.test?x=1", "https://ingress.example.test#x"} {
		c := valid
		c.IngressRTTURL = origin
		if c.validateIngressRTT() == nil {
			t.Fatalf("accepted %q", origin)
		}
	}
	c := valid
	c.ControlHostname = "ingress.example.test"
	if c.validateIngressRTT() == nil {
		t.Fatal("RTT may terminate control TLS")
	}
	c = valid
	c.IngressRTTConnectionLimit = 0
	if c.validateIngressRTT() == nil {
		t.Fatal("accepted unbounded RTT work")
	}
	c = Config{Role: RoleControl, ServerDomain: "example.test", IngressEntrypoints: map[string]string{"https://global.example.test": "ingress-a", "https://west.example.test": "ingress-a"}}
	if err := c.validateIngressRTT(); err != nil {
		t.Fatal("multiple independent entrypoints in one pool", err)
	}
}

func TestIngressRTTSettingsHaveTheirRoleOwner(t *testing.T) {
	for _, role := range []Role{RoleControl, RoleIngress, RoleRelay, RoleStandalone} {
		if SettingApplies("ingress_entrypoint", role) != role.RunsControl() {
			t.Fatal("ingress advertisement belongs to control", role)
		}
		for _, setting := range []string{"ingress_rtt_url", "ingress_tls_certificate_file", "ingress_tls_private_key_file", "ingress_rtt_connection_limit", "ingress_rtt_source_connection_limit"} {
			if SettingApplies(setting, role) != role.RunsIngress() {
				t.Fatal("ingress measurement belongs to ingress", setting, role)
			}
		}
	}
	values := Inspect(Config{Role: RoleIngress, IngressTLSPrivateKeyFile: "/private/key.pem"}, nil)
	if values["ingress_tls_private_key_file"].Value != "[redacted]" {
		t.Fatal("inspection exposed the private key path")
	}
}
