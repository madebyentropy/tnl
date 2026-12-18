package state

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentConfigurationRevisionIsIsolated(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "deployment_configuration_revision")
	ctx := t.Context()
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{
		Settings: &DeploymentSettings{},
		Services: map[string]ProjectServiceConfiguration{
			"database": {Protocol: "postgres", Target: "production.internal:5432"},
			"stage":    {Protocol: "postgres", Target: "staging.internal:5432"},
		},
	}
	host := pairPublicationHost(t, d, &r)
	production := projectServiceSelection(r, "production", "database")
	first, err := d.PushEnvironment(ctx, production)
	if err != nil {
		t.Fatal(err)
	}
	r = projectServiceSelection(r, "staging", "stage")
	r.ExpectedRevision = first.Revision
	project, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	declarations, err := controlstatedb.New(d.pool).ListProjectServiceDeclarations(ctx, controlstatedb.ListProjectServiceDeclarationsParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
	if err != nil || len(declarations) != 2 || declarations[0].Name != "database" || declarations[0].Protocol != "postgres" || declarations[1].Name != "stage" || declarations[1].Protocol != "postgres" {
		t.Fatal("logical declarations lost service names or protocols", declarations, err)
	}
	publishers := []PublisherAccess{host.access(t, d, production, false), host.access(t, d, r, false)}
	var initial []AssignedEnvironment
	for _, p := range publishers {
		env, err := d.AssignedEnvironment(ctx, p.Token, now)
		if err != nil || len(env.Services) != 1 {
			t.Fatal("expected one assigned service", err)
		}
		initial = append(initial, env)
	}
	if initial[0].Name != "production" || initial[1].Name != "staging" || initial[0].AssignmentID == initial[1].AssignmentID {
		t.Fatal("environments did not receive independent assignments")
	}
	previous := project
	r.ExpectedRevision = project.Revision
	stage := r.Configuration.Services["stage"]
	stage.Target = "new-staging.internal:5432"
	r.Configuration.Services["stage"] = stage
	project, err = d.PushEnvironment(ctx, r)
	if err != nil || project.ConfigurationHash == previous.ConfigurationHash {
		t.Fatal("staging retained its configuration hash", err)
	}
	for i, p := range publishers {
		before := initial[i]
		current, err := d.AssignedEnvironment(ctx, p.Token, now)
		if err != nil || current.AssignmentID != before.AssignmentID || current.EnvironmentID != before.EnvironmentID {
			t.Fatal("staging update replaced an assignment", err)
		}
		if before.Name == "production" {
			if !reflect.DeepEqual(current, before) {
				t.Fatal("staging update changed production assignments", current)
			}
		} else if current.Revision != before.Revision+1 || len(current.Services) != 1 || current.Services[0].Configuration.Target != stage.Target {
			t.Fatal("staging retained old targets or configuration facts", current)
		}
		var ciphertext []byte
		if err = d.pool.QueryRow(ctx, `SELECT configuration_ciphertext FROM control.deployments WHERE id=$1`, current.EnvironmentID).Scan(&ciphertext); err != nil || len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte("internal:5432")) {
			t.Fatal("deployment targets were not encrypted", err)
		}
		for _, service := range project.Services {
			if service.Deployment == current.Name && service.DesiredRevision != current.Revision {
				t.Fatal("service used another deployment's revision", service)
			}
		}
	}
}

func TestIntegrationDeploymentConfigurationRejectsInvalidShape(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "deployment_configuration_shape")
	r := appliedProjectRequest(t, d, now)
	r.Configuration.Services = map[string]ProjectServiceConfiguration{"db": {Protocol: "postgres", Target: "database.internal:5432"}}
	r = selectedProjectRequest(r, "production")
	applied, err := d.ApplyProjectConfiguration(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	row, err := controlstatedb.New(d.pool).LockDeploymentByID(t.Context(), applied.Deployments[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"unknown settings": []byte(`{"namespace":"` + row.Namespace + `","settings":{"unknown":true},"services":{}}`),
		"unknown binding":  []byte(`{"namespace":"` + row.Namespace + `","settings":{},"services":{"db":{"unknown":true,"protocol":"postgres","target":"database.internal:5432"}}}`),
		"trailing value":   []byte(`{"namespace":"` + row.Namespace + `","settings":{},"services":{}} {}`),
	} {
		t.Run(name, func(t *testing.T) {
			if name != "trailing value" && !json.Valid(data) {
				t.Fatal("invalid fixture JSON")
			}
			row.ConfigurationCiphertext, err = d.storageKey.Seal(deploymentConfigurationContext(row.ID), data)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.openDeploymentConfiguration(row); err == nil {
				t.Fatal("stored configuration accepted an invalid shape")
			}
		})
	}
}
