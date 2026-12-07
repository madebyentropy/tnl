package state

import (
	"bytes"
	"testing"
)

func TestIntegrationRegionalRoutingDefaultsAndChangesWithoutReplacingPublication(t *testing.T) {
	f := newAppliedEndpointFixture(t, "http", true, true)
	ctx := t.Context()
	before := f.authority(t)
	for _, policy := range []string{"", "round-robin", "regional"} {
		t.Run("policy="+policy, func(t *testing.T) {
			at := f.now
			if policy != "" {
				request := f.nextRequest(t)
				binding := request.Configuration.Services["api"]
				binding.HTTP.Routing = new(policy)
				request.Configuration.Services["api"] = binding
				if _, err := f.d.ApplyProjectConfiguration(ctx, request); err != nil {
					t.Fatal(err)
				}
				at = request.Now
			}
			if !bytes.Equal(before, f.authority(t)) {
				t.Fatal("routing change replaced a run, slot, grant, or credential")
			}
			snapshot, err := f.d.ReadIngressServices(ctx, f.ingress.IngressLeaseIdentity, at)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, run := range snapshot.Runs {
				if run.RunID != f.run.RunID {
					continue
				}
				found = true
				if run.RegionalRouting != (policy != "round-robin") {
					t.Fatal("routing policy did not reach ingress", run.RegionalRouting)
				}
				for _, relay := range run.Relays {
					var region string
					err := f.d.pool.QueryRow(ctx, `SELECT region FROM control.relay_leases WHERE relay_id=$1`, relay.RelayID).Scan(&region)
					if err != nil || relay.Region == "" || relay.Region != region {
						t.Fatal("routing region did not come from the connected process lease", relay.Region, err)
					}
				}
			}
			if !found {
				t.Fatal("routing change removed the existing run")
			}
		})
	}
}
