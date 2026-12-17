package state

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/failure"
)

func TestIntegrationDeploymentPublisherRevocationKeepsExactManagementScope(t *testing.T) {
	d, now, _, _ := newPublishRunPrerequisites(t)
	ctx := t.Context()
	r := appliedProjectRequest(t, d, now)
	r.Configuration.Services["db"] = ProjectServiceConfiguration{Protocol: "postgres", Target: "database.internal:5432"}
	host := pairPublicationHost(t, d, &r)
	scope := DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}
	push := func(name string, services ...string) Deployment {
		t.Helper()
		saved, err := d.PushEnvironment(ctx, projectServiceSelection(r, name, services...))
		if err != nil {
			t.Fatal(err)
		}
		r.ExpectedRevision = saved.Revision
		env, err := d.GetDeployment(ctx, scope, name)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	prod := push("production", "db")
	stage := push("staging", "db")
	broader := push("broader", "db", "web")
	proof, key := testPublisherProof(t, host.installation, host.integration.ID, "shared", now)
	pub, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(pub.Assignments) != 3 {
		t.Fatal("missing shared publisher", err)
	}
	grants := map[string]PublisherAccess{}
	for index, a := range pub.Assignments {
		grants[a.Name] = integrationPublisherAccess(t, d, pub, index, key, now)
	}
	f := deploymentPublicationFixture{d: d, now: now}
	target := startDeploymentServiceRun(t, f, grants["production"], prod.Services["db"].ID, "production")
	sibling := startDeploymentServiceRun(t, f, grants["broader"], broader.Services["web"].ID, "broader")
	request, private := managementRegistration(t, scope, now)
	request.AllDeployments, request.DeploymentIDs = false, []string{prod.ID, broader.ID}
	credential, err := d.RegisterDeploymentCredential(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	manager := scope
	manager.ActorID, manager.AccessToken = "untrusted-actor", managementAccess(t, d, credential, private, now).Token
	before := snapshotDeploymentRevocation(t, ctx, d, pub.ID)
	for _, test := range []struct {
		name, project string
		env           Deployment
		want          error
	}{
		{"wrong environment", scope.ProjectKey, stage, ErrDeploymentNotFound},
		{"wrong project", "missing", prod, ErrDeploymentNotFound},
		{"broader services", scope.ProjectKey, broader, ErrDeploymentAccess},
	} {
		t.Run(test.name, func(t *testing.T) {
			selected := manager
			selected.ProjectKey = test.project
			if err := d.DeleteDeployment(ctx, selected, test.env.ID, test.env.Revision, now); !failure.Only(err, test.want) {
				t.Fatal("management crossed its exact environment or service approval", err)
			}
			if snapshotDeploymentRevocation(t, ctx, d, pub.ID) != before {
				t.Fatal("denied deletion changed publisher state")
			}
		})
	}
	if _, err := d.RenameDeployment(ctx, r.TeamID, r.ProjectKey, prod.ID, "archived", r.ActorID, r.ExpectedRevision, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateDeployment(ctx, CreateDeploymentRequest{
		DeploymentScope: scope, Name: "production", IdempotencyKey: "reused-name",
		Targets: map[string]DeploymentTarget{"db": {Address: "replacement.internal:5432"}}, Now: now,
	}); !failure.Only(err, ErrServiceConflict) {
		t.Fatal("historical environment name allowed replacement identity", err)
	}
	historical, err := d.GetDeployment(ctx, manager, "production")
	if err != nil || historical.ID != prod.ID {
		t.Fatal("historical selector lost its original approved environment", err)
	}
	if err := d.DeleteDeployment(ctx, manager, "production", historical.Revision, now); err != nil {
		t.Fatal("historical selector discarded its original exact approval", err)
	}
	if _, err := d.AssignedEnvironment(ctx, grants["production"].Token, now); !failure.Only(err, ErrPublisherIdentity) {
		t.Fatal("deleted environment retained assignment access", err)
	}
	if err := d.AuthorizeConnectorPeerWatch(ctx, target.service.ID, target.run.RunID, target.run.RunNumber, target.run.Token, now); !failure.Only(err, ErrServiceAccess) {
		t.Fatal("deleted environment retained run authority", err)
	}
	if err := d.AuthorizeConnectorPeerWatch(ctx, sibling.service.ID, sibling.run.RunID, sibling.run.RunNumber, sibling.run.Token, now); err != nil {
		t.Fatal("narrow deletion stopped a sibling on the same publisher", err)
	}
	for _, name := range []string{"broader", "staging"} {
		if _, err := d.AssignedEnvironment(ctx, grants[name].Token, now); err != nil {
			t.Fatal("narrow deletion discarded a sibling's authority", name, err)
		}
	}
}
