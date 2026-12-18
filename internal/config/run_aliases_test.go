package config

import (
	"strings"
	"testing"
)

func TestRunAliasParentValidationAndDeploymentResolution(t *testing.T) {
	project := deploymentProjectFixture()
	selected, err := ResolveDeployment(project, "production")
	if err != nil || selected.Services["db"].RunAliasParent != nil || selected.Services["db"].Public != nil {
		t.Fatal("ordinary bindings acquired publisher addresses", err)
	}
	for _, parent := range []string{"*.example.test", "Example.test", "example.test.", "https://example.test", "example.test:443", " example.test", strings.Repeat("a.", 112) + "test"} {
		if err := ValidateTNL(TNL{Services: Services{"web": {RunAliasParent: &parent}}}); err == nil {
			t.Fatal("invalid alias parent accepted", parent)
		}
	}
	if err := ValidateTNL(TNL{Services: Services{"db": {
		Protocol: new("tcp"), Target: &ServiceTarget{Type: "address", Address: new(Target("localhost:3000"))},
		RunAliasParent: new("example.test"),
	}}}); err == nil {
		t.Fatal("non-HTTP service accepted run aliases")
	}
}

func TestDeploymentCertificateScopeValidation(t *testing.T) {
	parent := "publishers.api.example.test"
	valid := Binding{HTTP: &ProtocolTarget{Address: new(Target("https://web.internal"))}, Hostname: new("api.example.test"), Public: new(true), PublisherAddresses: true}
	project := deploymentProjectFixture()
	project.Environments["production"].Services["web"] = valid
	resolved, err := ResolveDeployment(project, "production")
	if err != nil || resolved.Services["web"].CertificateScope == nil || *resolved.Services["web"].CertificateScope != parent {
		t.Fatal("deployment lost its certificate scope", err)
	}
	for _, hostname := range []string{parent, "another." + parent, "deep.nested." + parent} {
		project.Environments["production"].Services["other"] = Binding{HTTP: &ProtocolTarget{Address: new(Target("3000"))}, Hostname: &hostname}
		if err := ValidateProject(project); err == nil || !strings.Contains(err.Error(), "reserved for publisher addresses") {
			t.Fatal("publisher subtree collision", hostname, err)
		}
	}
	delete(project.Environments["production"].Services, "other")
	for _, change := range []func(*Binding){
		func(b *Binding) { b.Hostname = nil },
		func(b *Binding) { b.Public = new(false) },
		func(b *Binding) { b.HTTP = nil; b.TCP = &ProtocolTarget{Address: new(Target("localhost:3000"))} },
		func(b *Binding) { b.Hostname = new("*." + parent) },
	} {
		binding := valid
		change(&binding)
		project.Environments["production"].Services["web"] = binding
		if _, err := ResolveDeployment(project, "production"); err == nil {
			t.Fatal("accepted invalid wildcard binding")
		}
	}
}
