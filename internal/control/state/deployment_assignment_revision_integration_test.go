package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentHTTPAssignmentIgnoresRunLifecycle(t *testing.T) {
	d, now, _, leases := newPublishRunPrerequisites(t)
	ctx := t.Context()
	request := appliedProjectRequest(t, d, now)
	request.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"web": {Target: "http://web.internal:3000"},
		"api": {Target: "http://api.internal:3000"},
	}}
	request = selectedProjectRequest(request, "production")
	host := pairPublicationHost(t, d, &request)
	applied, err := d.PushEnvironment(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	access := host.access(t, d, request, false)
	initial, err := d.AssignedEnvironment(ctx, access.Token, now)
	if err != nil || len(initial.Services) != 2 {
		t.Fatal("missing HTTP service assignments", err)
	}
	find := func(assignments AssignedEnvironment, name string) DeploymentPublisherServiceAssignment {
		t.Helper()
		for _, assignment := range assignments.Services {
			if assignment.Service == name {
				return assignment
			}
		}
		t.Fatal("missing binding", name)
		return DeploymentPublisherServiceAssignment{}
	}
	web := find(initial, "web")
	wire, err := json.Marshal(web)
	if err != nil || !bytes.Contains(wire, []byte(`"trust_revision":"`)) || web.TrustRevision < 1 || bytes.Contains(wire, []byte(`"service_kind"`)) {
		t.Fatal("HTTP assignment did not use an ordinary service trust revision", err)
	}
	saved, err := d.GetServiceForPublisher(ctx, web.ServiceID, access.PublisherIdentity, now)
	if err != nil {
		t.Fatal(err)
	}
	run := readyAppliedServiceRun(t, d, access, nil, saved, netip.MustParseAddr("127.0.0.1"), leases, now)
	for poll := range 3 {
		if _, err := d.HeartbeatServiceRun(ctx, run.ServiceID, run.RunID, run.Token, now.Add(time.Duration(poll)*time.Second), ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
			t.Fatal(err)
		}
		current, err := d.AssignedEnvironment(ctx, access.Token, now)
		if err != nil || !reflect.DeepEqual(current, initial) {
			t.Fatal("publication lifecycle changed a configuration assignment", current.Services, err)
		}
	}
	request.ExpectedRevision = applied.Revision
	api := request.Configuration.Services["api"]
	api.Target = "http://replacement.internal:3000"
	request.Configuration.Services["api"] = api
	_, err = d.PushEnvironment(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	current, err := d.AssignedEnvironment(ctx, access.Token, now)
	if err != nil || !reflect.DeepEqual(find(current, "web"), web) || reflect.DeepEqual(find(current, "api"), find(initial, "api")) {
		t.Fatal("changing one binding changed its unchanged sibling or retained old configuration", err)
	}
	if _, err := d.HeartbeatServiceRun(ctx, run.ServiceID, run.RunID, run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
		t.Fatal("sibling configuration change closed the steady publication", err)
	}
	webConfiguration := request.Configuration.Services["web"]
	webConfiguration.Target = "http://replacement-web.internal:3000"
	updated, err := d.UpdateDeployment(ctx, UpdateDeploymentRequest{
		DeploymentScope: DeploymentScope{TeamID: request.TeamID, ProjectKey: request.ProjectKey, ActorID: request.ActorID},
		Selector:        initial.EnvironmentID, ExpectedRevision: current.Revision,
		Targets: map[string]DeploymentTarget{"web": {Address: webConfiguration.Target}}, Now: now,
	})
	if err != nil || updated.Services["web"].ID != web.ServiceID {
		t.Fatal("target change lost the saved HTTP service binding", err)
	}
	changed, err := d.AssignedEnvironment(ctx, access.Token, now)
	if err != nil || reflect.DeepEqual(find(changed, "web"), web) || !reflect.DeepEqual(find(changed, "api"), find(current, "api")) {
		t.Fatal("target change did not isolate replacement to the changed binding", err)
	}
	closed, err := controlstatedb.New(d.pool).LockServiceRun(ctx, controlstatedb.LockServiceRunParams{ID: run.RunID, ServiceID: run.ServiceID})
	if err != nil || !closed.ClosedAt.Valid || closed.State != "closed" {
		t.Fatal("real configuration change did not close the old run", err)
	}
	if _, err := d.HeartbeatServiceRun(ctx, run.ServiceID, run.RunID, run.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); !errors.Is(err, ErrServiceAccess) && !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("real configuration change left its old run open", err)
	}
}

func TestIntegrationDeploymentHTTPWorkerSurvivesAssignmentPolls(t *testing.T) {
	d, now, _, leases := newPublishRunPrerequisites(t)
	ctx := t.Context()
	request := appliedProjectRequest(t, d, now)
	request.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"web": {Target: "https://web.internal:3000", TargetTLS: &ProjectTargetTLS{Hostname: "web.internal"}},
		"api": {Target: "http://api.internal:3000"},
	}}
	request = selectedProjectRequest(request, "production")
	host := pairPublicationHost(t, d, &request)
	applied, err := d.PushEnvironment(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	access := host.access(t, d, request, false)
	poll := func() AssignedEnvironment {
		t.Helper()
		env, err := d.AssignedEnvironment(ctx, access.Token, now)
		if err != nil || env.AssignmentID != applied.AssignmentID || len(env.Services) != 2 ||
			env.Services[0].Service != "api" || env.Services[1].Service != "web" {
			t.Fatal("lost assigned HTTP services", err)
		}
		return env
	}
	bindings := poll()
	configuration := request.Configuration.Services["web"]
	var active ServiceRunState
	for _, change := range []string{"initial", "target", "trust", "policy"} {
		if change != "initial" {
			previous := bindings
			switch change {
			case "target":
				configuration.Target = "https://replacement.internal:3000"
			case "trust":
				configuration.TargetTLS = &ProjectTargetTLS{Hostname: "replacement.internal"}
			case "policy":
				configuration.HTTP = &config.HTTPService{Access: &config.Access{Mode: "anonymous"}}
			}
			request.ExpectedRevision = applied.Revision
			request.Configuration.Services["web"] = configuration
			applied, err = d.PushEnvironment(ctx, request)
			if err != nil {
				t.Fatal("binding mutation failed", change, err)
			}
			closed, err := controlstatedb.New(d.pool).LockServiceRun(ctx, controlstatedb.LockServiceRunParams{ID: active.RunID, ServiceID: active.ServiceID})
			if err != nil || !closed.ClosedAt.Valid || closed.State != "closed" {
				t.Fatal("binding change did not close the previous run", change, err)
			}
			bindings = poll()
			if bindings.Revision <= previous.Revision || !reflect.DeepEqual(bindings.Services[0], previous.Services[0]) ||
				bindings.Services[1].ServiceID != previous.Services[1].ServiceID || reflect.DeepEqual(bindings.Services[1], previous.Services[1]) {
				t.Fatal("expected only the web binding to change", change)
			}
		}
		f := deploymentPublicationFixture{d: d, now: now}
		run := startDeploymentServiceRun(t, f, access, bindings.Services[1].ServiceID, "native-"+change)
		readyDeploymentServiceRun(t, d, run, leases, now)
		active = run.run
		for range 3 {
			if !reflect.DeepEqual(poll(), bindings) {
				t.Fatal("ready run changed its worker definition", change)
			}
		}
		if _, err := d.HeartbeatServiceRun(ctx, active.ServiceID, active.RunID, active.Token, now, ServiceRunHealth{Healthy: true, StreamCapacity: 64}); err != nil {
			t.Fatal("steady assignment polling closed its active run", change, err)
		}
	}
}
