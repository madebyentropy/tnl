package state

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/region"
)

func TestIntegrationRegionalRankingMigration(t *testing.T) {
	for _, version := range []int64{9, 14} {
		t.Run(fmt.Sprintf("from-v%d", version), func(t *testing.T) {
			checkPopulatedDNSSchemaUpgrade(t, version)
		})
	}
}

func TestIntegrationServiceRunRetainsMoreThanEightRegionPreferences(t *testing.T) {
	f := newServicePublicationFixture(t)
	if err := f.database.CloseServiceRun(t.Context(), f.service.ID, f.run.RunID, f.run.Token, f.now); err != nil {
		t.Fatal(err)
	}
	var preferences []string
	for _, r := range region.All()[:12] {
		preferences = append(preferences, string(r.ID))
	}
	prepared, err := f.database.PrepareServiceRun(t.Context(), f.service.ID, f.publisher, "many-regions", f.now, ServiceRunRequest{
		Metadata: f.service.ServiceMetadata, PreferredRegions: preferences,
	})
	if err != nil {
		t.Fatal(err)
	}
	var saved []string
	if err := f.database.pool.QueryRow(t.Context(), `SELECT preferred_regions FROM control.service_runs WHERE id=$1`, prepared.RunID).Scan(&saved); err != nil || !slices.Equal(saved, preferences) {
		t.Fatal("saved run truncated automatic region ranking", saved, err)
	}
}

func TestIntegrationSavedDeploymentRegionsOverridePublisherMeasurements(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "deployment_regions")
	regionalRelays(t, d, now)
	request := appliedProjectRequest(t, d, now)
	request.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{PreferredRegions: []string{"aws:us-east-1"}},
		Services: map[string]ProjectServiceConfiguration{"web": {Protocol: "http", Target: "http://app.internal:3000"}}}
	request = selectedProjectRequest(request, "production")
	host := pairPublicationHost(t, d, &request)
	applied, err := d.PushEnvironment(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	access, env := host.assigned(t, d, request, false)
	if len(env.Services) != 1 {
		t.Fatal("missing deployment service assignment")
	}
	assignment := env.Services[0]
	if !slices.Equal(assignment.PreferredRegions, []string{"aws:us-east-1"}) {
		t.Fatal("assignment lost explicit deployment preferences", assignment.PreferredRegions)
	}
	saved, err := d.GetServiceForPublisher(t.Context(), assignment.ServiceID, access.PublisherIdentity, now)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := d.PrepareServiceRun(t.Context(), assignment.ServiceID, access.PublisherIdentity, "measured-regions", now, ServiceRunRequest{
		Metadata: saved.ServiceMetadata, PreferredRegions: []string{"aws:us-west-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var preferences []string
	if err := d.pool.QueryRow(t.Context(), `SELECT preferred_regions FROM control.service_runs WHERE id=$1`, prepared.RunID).Scan(&preferences); err != nil || !slices.Equal(preferences, []string{"aws:us-east-1"}) {
		t.Fatal("publisher measurements overrode saved operator intent", preferences, err)
	}
	run, err := d.StartServiceRun(t.Context(), saved.ID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, now)
	if err != nil {
		t.Fatal(err)
	}
	request.ExpectedRevision = applied.Revision
	request.Configuration.Settings.PreferredRegions = []string{"aws:us-west-1"}
	if _, err := d.ApplyProjectConfiguration(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	renewed, err := d.HeartbeatServiceRun(t.Context(), saved.ID, run.RunID, run.Token, now.Add(time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64})
	if err != nil || !slices.Equal(renewed.Connections, run.Connections) {
		t.Fatal("changed regional preferences moved existing publisher assignments", err)
	}
}
