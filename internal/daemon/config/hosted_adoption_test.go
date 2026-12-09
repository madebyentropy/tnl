package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/failure"
)

func TestHostedAdoptionRequiresExplicitControlPolicy(t *testing.T) {
	if err := (Config{}).validateHostedAdoption(); err != nil {
		t.Fatal("disabled adoption acquired a configuration requirement", err)
	}
	good := Config{Role: RoleControl, OIDCIssuer: "https://account.example.test", HostedAdoptionEnabled: true,
		HostedAdoptionExcludedSubjects:   []string{"internal-subject"},
		HostedAdoptionExcludedTeams:      []string{"tm_" + strings.Repeat("A", 22)},
		HostedAdoptionExcludedPublishers: []string{"pub_" + strings.Repeat("B", 22)}}
	if err := good.validateHostedAdoption(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Role = RoleRelay },
		func(c *Config) { c.OIDCIssuer = "" },
		func(c *Config) { c.HostedAdoptionExcludedSubjects = []string{"private-subject", "private-subject"} },
		func(c *Config) { c.HostedAdoptionExcludedTeams = []string{"unbounded-private-team"} },
		func(c *Config) { c.HostedAdoptionExcludedPublishers = []string{"private-publisher\n"} },
	} {
		cfg := good
		change(&cfg)
		err := cfg.validateHostedAdoption()
		reason, definition, ok := failure.Describe(err)
		if !ok || reason != failure.ServerConfigInvalid || definition.Retry != failure.RetryAfterChange || errors.Unwrap(err) == nil {
			t.Fatalf("adoption policy failure lost classification or cause: %v", err)
		}
		if strings.Contains(failure.SafeMessage(err, failure.Unexpected), "private-") {
			t.Fatal("adoption diagnostic exposed an exclusion")
		}
	}
}
