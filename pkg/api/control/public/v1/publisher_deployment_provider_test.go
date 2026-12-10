package controlv1_test

import (
	"encoding/json"
	"strings"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestPublisherDeploymentProviderKeepsExistingGoAPIAndStringWire(t *testing.T) {
	if !controlv1.Aws.Valid() || controlv1.Aws != "aws" {
		t.Fatal("existing AWS label changed")
	}
	for _, value := range []string{"aws", "fly", "hetzner", "local", "private-cloud-2", "a", strings.Repeat("a", 32)} {
		provider := controlv1.PublisherDeploymentReportProvider(value)
		if !provider.Valid() {
			t.Fatal("bounded provider label rejected", value)
		}
		wire, err := json.Marshal(provider)
		if err != nil || string(wire) != `"`+value+`"` {
			t.Fatal("provider changed string wire format", err)
		}
		var decoded controlv1.PublisherDeploymentReportProvider
		if err := json.Unmarshal(wire, &decoded); err != nil || decoded != provider {
			t.Fatal("provider label did not round-trip", err)
		}
	}
	for _, value := range []string{"", "AWS", "-aws", "aws-", "2cloud", "private cloud", "cloud/name", "cloud\nname", strings.Repeat("a", 33)} {
		if controlv1.PublisherDeploymentReportProvider(value).Valid() {
			t.Fatal("invalid provider label accepted")
		}
	}
}
