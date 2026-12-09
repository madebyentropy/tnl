package observability

import (
	"strings"
	"testing"
	"time"
)

func TestHostedAdoptionDistinguishesDisabledZeroAndStale(t *testing.T) {
	m := New("control")
	defer m.Shutdown(t.Context())
	const name = "tnl_control_hosted_accounts_1d"
	if strings.Contains(metricsText(t, m), name+" ") {
		t.Fatal("disabled or unverified adoption became a zero population")
	}
	m.ReplaceHostedAdoption(HostedAdoptionSnapshot{ObservedAt: time.Now(), Week: 2, Month: 3})
	text := metricsText(t, m)
	for _, want := range []string{name + " 0", "tnl_control_hosted_accounts_7d 2", "tnl_control_hosted_accounts_30d 3"} {
		if !strings.Contains(text, want) {
			t.Fatal("missing complete account sample", want)
		}
	}
	m.ReplaceHostedAdoption(HostedAdoptionSnapshot{ObservedAt: time.Now().Add(-time.Hour), Today: 99})
	if strings.Contains(metricsText(t, m), name+" 99") {
		t.Fatal("an older collector replaced a newer complete sample")
	}
	stale := New("control")
	defer stale.Shutdown(t.Context())
	stale.ReplaceHostedAdoption(HostedAdoptionSnapshot{ObservedAt: time.Now().Add(-2 * HostedAdoptionFreshness), Today: 99})
	if strings.Contains(metricsText(t, stale), name+" ") {
		t.Fatal("stale account counts remained current")
	}
	for _, definition := range m.InstrumentDefinitions() {
		if !strings.HasPrefix(definition.Name, "tnl_control_hosted_") {
			continue
		}
		for _, key := range definition.Dimensions {
			if key != MetricOverflow.Key() {
				t.Fatal("hosted adoption exports an identity or unbounded dimension", key)
			}
		}
	}
}
