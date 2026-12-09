package public

import (
	"encoding/json"
	"slices"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestRelayEntrypointDiscoveryIsDeploymentDriven(t *testing.T) {
	facts := controlDiscovery(Config{RelayEntrypoints: map[string]string{
		"aws:us-west-1": "relay-west.example.test:443",
		"aws:us-east-1": "relay-east.example.test:8443",
	}})
	want := []controlv1.InfrastructureEntrypoint{
		{Region: new("aws:us-east-1"), Url: "https://relay-east.example.test:8443"},
		{Region: new("aws:us-west-1"), Url: "https://relay-west.example.test"},
	}
	if facts.RelayEntrypoints == nil || !slices.EqualFunc(*facts.RelayEntrypoints, want, func(a, b controlv1.InfrastructureEntrypoint) bool {
		return a.Url == b.Url && a.Region != nil && b.Region != nil && *a.Region == *b.Region
	}) {
		t.Fatal("discovery lost configured endpoint identity or stable ordering", facts.RelayEntrypoints)
	}
	if controlDiscovery(Config{}).RelayEntrypoints != nil {
		t.Fatal("unconfigured discovery invented deployed regions")
	}
	wire, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	if _, exists := fields["regional_relays"]; exists || fields["relay_entrypoints"] == nil {
		t.Fatal("discovery retained the retired field")
	}
}
