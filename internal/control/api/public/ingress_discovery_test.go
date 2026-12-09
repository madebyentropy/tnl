package public

import "testing"

func TestDiscoveryAdvertisesOnlyExplicitIngressOrigins(t *testing.T) {
	if controlDiscovery(Config{ServerDomain: "example.test"}).IngressEntrypoints != nil {
		t.Fatal("inferred an ingress hostname")
	}
	facts := controlDiscovery(Config{IngressEntrypoints: map[string]string{"https://west.example.test": "ingress-a", "https://east.example.test": "ingress-a"}})
	if facts.IngressEntrypoints == nil || len(*facts.IngressEntrypoints) != 2 ||
		(*facts.IngressEntrypoints)[0].Url != "https://east.example.test" || (*facts.IngressEntrypoints)[0].Region != nil {
		t.Fatal("lost explicit entrypoints")
	}
}
