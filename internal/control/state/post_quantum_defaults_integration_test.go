package state

import "testing"

func TestIntegrationPostQuantumSavedServiceDefaultsPreserveDeclarations(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "post_quantum_defaults")
	actor := oidcRouteRequest(t, d, now)
	for _, protocol := range []string{"http", "tcp", "postgres", "mysql"} {
		for _, test := range []struct {
			name    string
			require *bool
			want    bool
		}{
			{"omitted", nil, true},
			{"required", new(true), true},
			{"exception", new(false), false},
		} {
			t.Run(protocol+"/"+test.name, func(t *testing.T) {
				name := protocol + "-" + test.name
				declaration := ProjectServiceConfiguration{Protocol: protocol, Target: "127.0.0.1:3000", RequirePostQuantum: test.require}
				service, err := d.CreateServiceAt(t.Context(), actor.TeamID, actor.ActingIdentityID,
					name, name, ServicePlacement{}, now, ServiceMetadata{}, &declaration)
				if err != nil || service.RequirePostQuantum != test.want {
					t.Fatal("saved service lost its visitor TLS choice", service.RequirePostQuantum, err)
				}
				saved, digest, err := d.GetServiceConfiguration(t.Context(), service.ID, actor.ActingIdentityID)
				if err != nil || saved == nil || !ValidServiceConfigurationDigest(digest) {
					t.Fatal("saved declaration was unavailable", err)
				}
				if (saved.RequirePostQuantum == nil) != (test.require == nil) ||
					test.require != nil && *saved.RequirePostQuantum != *test.require {
					t.Fatal("effective visitor policy overwrote the owner's declaration")
				}
				retry, err := d.CreateServiceAt(t.Context(), actor.TeamID, actor.ActingIdentityID,
					name, name, ServicePlacement{}, now, ServiceMetadata{}, &declaration)
				if err != nil || retry.ID != service.ID || retry.RequirePostQuantum != test.want || retry.TrustRevision != service.TrustRevision {
					t.Fatal("strict default broke exact create recovery or target trust", err)
				}
			})
		}
	}
}

func TestIntegrationPostQuantumDefaultRetainsRecoveredCreationPolicy(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "post_quantum_recovery")
	actor := oidcRouteRequest(t, d, now)
	for _, test := range []struct {
		name          string
		configuration *ProjectServiceConfiguration
	}{
		{"metadata-only", nil},
		{"declaration", &ProjectServiceConfiguration{Protocol: "tcp", Target: "127.0.0.1:3000"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			metadata := ServiceMetadata{Protocol: "tcp"}
			created, err := d.CreateServiceAt(t.Context(), actor.TeamID, actor.ActingIdentityID,
				test.name, test.name, ServicePlacement{}, now, metadata, test.configuration)
			if err != nil {
				t.Fatal(err)
			}
			// reproduce the saved default from the previous binary without
			// changing its exact creation receipt or encrypted declaration.
			if _, err := d.pool.Exec(t.Context(), `UPDATE control.services SET require_post_quantum=false WHERE id=$1`, created.ID); err != nil {
				t.Fatal(err)
			}
			recovered, err := d.CreateServiceAt(t.Context(), actor.TeamID, actor.ActingIdentityID,
				test.name, test.name, ServicePlacement{}, now, metadata, test.configuration)
			if err != nil || recovered.ID != created.ID || recovered.RequirePostQuantum || !recovered.Recovered {
				t.Fatal("new default broke exact creation recovery or rewrote its saved policy", err)
			}
		})
	}
}
