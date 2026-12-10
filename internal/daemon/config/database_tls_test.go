package config

import "testing"

func TestDatabaseTLSExceptionDefaultsSourcesAndOwnership(t *testing.T) {
	for _, role := range []Role{RoleControl, RoleStandalone} {
		t.Run(string(role), func(t *testing.T) {
			base := validCertificateConfig(t, role)
			if base.AllowClassicalDatabaseTLS {
				t.Fatal("database TLS did not default to hybrid-only")
			}
			setting := Inspect(base, nil)["allow_classical_database_tls"]
			if setting.Value != false || setting.Source != "default" {
				t.Fatal("inspection lost the strict database default", setting)
			}
			t.Setenv("TNLD_ALLOW_CLASSICAL_DATABASE_TLS", "true")
			if !validCertificateConfig(t, role).AllowClassicalDatabaseTLS {
				t.Fatal("database environment exception was ignored")
			}
			disabled := validCertificateConfig(t, role, "--allow-classical-database-tls=false")
			if disabled.AllowClassicalDatabaseTLS {
				t.Fatal("explicit strict flag did not override the environment")
			}
			t.Setenv("TNLD_ALLOW_CLASSICAL_DATABASE_TLS", "false")
			if !validCertificateConfig(t, role, "--allow-classical-database-tls").AllowClassicalDatabaseTLS {
				t.Fatal("database flag exception was ignored")
			}
		})
	}
	for _, role := range []Role{RoleIngress, RoleRelay} {
		base := validCertificateConfig(t, role)
		if _, ok := Inspect(base, nil)["allow_classical_database_tls"]; ok {
			t.Fatal("another role exposed the database exception")
		}
		for _, enabled := range []bool{false, true} {
			base.AllowClassicalDatabaseTLS = enabled
			if _, err := ResolveExplicit(base, map[string]bool{"allow_classical_database_tls": true}); err == nil {
				t.Fatal("another role accepted an explicit database exception")
			}
		}
	}
}
