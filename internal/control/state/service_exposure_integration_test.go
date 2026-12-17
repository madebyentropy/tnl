package state

import (
	"errors"
	"testing"

	"github.com/madebyentropy/tnl/internal/naming/tcpport"
)

func TestIntegrationPerServiceExposureKeepsPrivateRunsAndCapacity(t *testing.T) {
	d, now, _, _ := newPublishRunPrerequisites(t)
	ctx := t.Context()
	if err := d.ConfigureIngressServicePorts(ctx, PrimaryIngressPoolID, []tcpport.Range{{First: 25443, Last: 25443}}); err != nil {
		t.Fatal(err)
	}
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"api":     {Protocol: "tcp", Target: "app.internal:3000", Public: new(true)},
		"db":      {Protocol: "postgres", Target: "db.internal:5432", Public: new(false)},
		"private": {Target: "http://private.internal:3000"},
	}}
	r = selectedProjectRequest(r, "production")
	host := pairPublicationHost(t, d, &r)
	applied, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]AppliedProjectService{}
	for _, service := range applied.Services {
		byName[service.Service] = service
	}
	if !byName["api"].Public || byName["api"].Port != 25443 || byName["db"].Public || byName["db"].Port != 0 {
		t.Fatal("mixed exposure allocated the wrong public bindings", applied.Services)
	}
	if byName["private"].Public || byName["private"].Port != 443 || len(applied.Deployments) != 1 || !applied.Deployments[0].Public {
		t.Fatal("omission inherited exposure or deployment summary lost its public binding", applied)
	}
	access, env := host.assigned(t, d, r, false)
	runs := map[string]ServiceRunPreparation{}
	for _, assignment := range env.Services {
		if assignment.Configuration.Public != nil {
			t.Fatal("control reachability leaked into publisher lifecycle settings")
		}
		prepared, err := d.PrepareServiceRun(ctx, assignment.ServiceID, access.PublisherIdentity, "mixed-"+assignment.Service, now, ServiceRunRequest{Metadata: ServiceMetadata{Protocol: assignment.Configuration.Protocol, TrustRevision: assignment.TrustRevision}})
		if err != nil {
			t.Fatal(err)
		}
		runs[assignment.Service] = prepared
	}
	setPublic := func(name string, public bool) {
		service := r.Configuration.Services[name]
		service.Public = new(public)
		r.Configuration.Services[name] = service
	}
	r.ExpectedRevision = applied.Revision
	setPublic("api", false)
	disabled, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled.Deployments) != 1 || disabled.Deployments[0].Public {
		t.Fatal("deployment public summary retained a removed default", disabled.Deployments)
	}
	for _, service := range disabled.Services {
		if service.Public || service.ServiceID != byName[service.Service].ServiceID || service.Port != byName[service.Service].Port || service.TrustRevision != byName[service.Service].TrustRevision {
			t.Fatal("disable changed a retained binding or private identity", service)
		}
	}
	// disabling the public API keeps its reservation, so enabling the database
	// still fails atomically. neither publisher nor connector authority is traded.
	r.ExpectedRevision = disabled.Revision
	setPublic("db", true)
	if _, err := d.PushEnvironment(ctx, r); !errors.Is(err, ErrServicePortsExhausted) {
		t.Fatal("public database ignored retained capacity", err)
	}
	current, err := d.GetProjectConfiguration(ctx, r.TeamID, r.ProjectKey, r.ActorID, "production")
	if err != nil || current.Revision != disabled.Revision || *current.Configuration.Services["db"].Public {
		t.Fatal("failed enable partially committed", current.Revision, err)
	}
	setPublic("db", false)
	setPublic("api", true)
	reenabled, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range reenabled.Services {
		old := byName[service.Service]
		if service.Public != (service.Service == "api") || service.ServiceID != old.ServiceID || service.Port != old.Port || service.TrustRevision != old.TrustRevision {
			t.Fatal("re-enable changed an exact service binding", service)
		}
	}
	assignments, err := d.AssignedEnvironment(ctx, access.Token, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, assignment := range assignments.Services {
		if assignment.GrantID != access.PublisherIdentity.GrantID || assignment.Configuration.Public != nil || runs[assignment.Service].ServiceID != assignment.ServiceID {
			t.Fatal("exposure replaced a publication grant or lifecycle")
		}
	}
	if len(assignments.Services) != len(runs) {
		t.Fatal("exposure removed a publication assignment")
	}
	for name, run := range runs {
		if _, err := d.StartServiceRun(ctx, run.ServiceID, run.RunID, run.RunNumber, access.PublisherIdentity, now); err != nil {
			t.Fatal("exposure closed an independently authorized run", name, err)
		}
	}
}
