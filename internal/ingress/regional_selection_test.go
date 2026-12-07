package ingress

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

func regionalSelectionFixture(t *testing.T, regional bool, ingress string, regions ...string) (*Server, *serviceSelectionControl) {
	t.Helper()
	config, control, _ := serviceSelectionConfig(t, len(regions), true)
	control.regional = regional
	lease := config.CurrentLease()
	lease.Region = ingress
	config.CurrentLease = func() ingressv1.IngressLease { return lease }
	for i, region := range regions {
		control.runs[i].ConnectedRelays[0].Region = region
	}
	return serviceSelectionHTTPServer(t, config), control
}

func regionalSelect(t *testing.T, server *Server, hostname string) selectedServiceRun {
	t.Helper()
	admission := server.newServiceAdmission()
	defer admission.close()
	selected, err := server.selectPublicRun(t.Context(), server.config.CurrentLease(),
		netip.MustParseAddrPort("192.0.2.4:42000"), netip.MustParseAddrPort("203.0.113.10:443"), hostname, admission)
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

func TestRegionalSelectionRotatesWithinLocalTier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, control := regionalSelectionFixture(t, true, "aws:us-west-1",
			"aws:us-east-1", "aws:us-east-1", "aws:us-east-1", "aws:us-west-1", "aws:us-west-1")
		counts := make(map[string]int)
		for range 10 {
			counts[regionalSelect(t, server, "route.example").runID]++
		}
		if len(counts) != 2 || counts[control.runs[3].ServiceRunId] != 5 || counts[control.runs[4].ServiceRunId] != 5 {
			t.Fatal("remote entries biased local selection", counts)
		}
	})
}

func TestRegionalSelectionFallsBackOnLocalCapacity(t *testing.T) {
	for _, reason := range []string{"service_connections", "service_connection_total", "service_connection_rate"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, control := regionalSelectionFixture(t, true, "aws:us-west-1",
					"aws:us-east-1", "aws:us-west-1", "aws:us-east-1")
				if reason == "service_connection_total" {
					control.runs[1].Traffic.TotalConnections = new(int64(1))
					time.Sleep(time.Millisecond)
					applyServiceRoutingFixture(t, server)
				}
				exhaustSelectionRun(t, server, control.runs[1], reason)
				server.traffic.runs[selectionRunKey(control.runs[1])].seen = time.Now()
				counts := make(map[string]int)
				for range 4 {
					counts[regionalSelect(t, server, "route.example").runID]++
				}
				if len(counts) != 2 || counts[control.runs[0].ServiceRunId] != 2 || counts[control.runs[2].ServiceRunId] != 2 {
					t.Fatal("local exhaustion did not rotate remote candidates", counts)
				}
			})
		})
	}
}

func TestRegionalSelectionDefaultsToRegional(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, control := regionalSelectionFixture(t, true, "aws:us-west-1", "aws:us-east-1", "aws:us-west-1")
		time.Sleep(time.Millisecond)
		lease := server.config.CurrentLease()
		snapshot, err := control.ReadIngressServices(t.Context(), lease.IngressId, ingressv1.IngressLeaseIdentity{
			IngressId: lease.IngressId, IngressRunId: lease.IngressRunId, IngressLeaseRevision: lease.IngressLeaseRevision,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := range snapshot.Runs {
			snapshot.Runs[i].RegionalRouting = nil
		}
		if err := server.services.apply(time.Now(), lease, snapshot); err != nil {
			t.Fatal(err)
		}
		if got := regionalSelect(t, server, "route.example"); got.runID != control.runs[1].ServiceRunId {
			t.Fatal("omitted policy did not prefer the local run", got.runID)
		}
	})
}

func TestRegionalSelectionDefaultAndUnknownRegions(t *testing.T) {
	for _, test := range []struct {
		name, ingress, relay string
		regional             bool
	}{
		{"round-robin override", "aws:us-west-1", "aws:us-west-1", false},
		{"local", "local", "local", true},
		{"missing", "", "", true},
		{"unknown", "future:region", "future:region", true},
		{"different provider", "aws:us-west-1", "fly:sjc", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, control := regionalSelectionFixture(t, test.regional, test.ingress, "aws:us-east-1", test.relay)
			for i := range 4 {
				if got := regionalSelect(t, server, "route.example"); got.runID != control.runs[i%2].ServiceRunId {
					t.Fatal("nonlocal facts changed ordinary rotation", got.runID)
				}
			}
		})
	}
}

func TestRegionalSelectionExpiredLocalPathAndExactAlias(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, control := regionalSelectionFixture(t, true, "aws:us-west-1", "aws:us-east-1", "aws:us-west-1")
		// install one exact remote alias and an expired local path whose run
		// remains reachable through its second, remote connection.
		lease := server.config.CurrentLease()
		time.Sleep(time.Millisecond)
		snapshot, err := control.ReadIngressServices(t.Context(), lease.IngressId, ingressv1.IngressLeaseIdentity{
			IngressId: lease.IngressId, IngressRunId: lease.IngressRunId, IngressLeaseRevision: lease.IngressLeaseRevision,
		})
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Runs[0].RunHostname = new("exact.example")
		snapshot.Runs[1].ConnectedRelays[0].ServingUntil = time.Now().Add(time.Second)
		remote := control.relays[1]
		remote.Region = "aws:us-east-1"
		snapshot.Runs[1].ConnectedRelays = append(snapshot.Runs[1].ConnectedRelays, remote)
		if err := server.services.apply(time.Now(), lease, snapshot); err != nil {
			t.Fatal(err)
		}
		if got := regionalSelect(t, server, "exact.example"); got.runID != control.runs[0].ServiceRunId {
			t.Fatal("exact hostname selected a local sibling", got.runID)
		}
		time.Sleep(2 * time.Second)
		server.nextServiceRun.Store(0)
		if got := regionalSelect(t, server, "route.example"); got.runID != control.runs[0].ServiceRunId {
			t.Fatal("expired local path retained locality preference", got.runID)
		}
	})
}

func TestRegionalRelaySelectionUsesLocalSlotFirst(t *testing.T) {
	now := time.Now()
	relays := []ingressv1.ServiceRelay{
		{ConnectionSlot: 0, Region: "aws:us-east-1", ServingUntil: now.Add(time.Minute)},
		{ConnectionSlot: 1, Region: "aws:us-west-1", ServingUntil: now.Add(time.Minute)},
	}
	for next := range uint64(4) {
		ordered := regionalRelayOrder(relays, "aws:us-west-1", true, next)
		if ordered[0].ConnectionSlot != 1 || ordered[1].ConnectionSlot != 0 || relays[0].ConnectionSlot != 0 {
			t.Fatal("local path was not first or borrowed snapshot was modified", ordered)
		}
	}
}
