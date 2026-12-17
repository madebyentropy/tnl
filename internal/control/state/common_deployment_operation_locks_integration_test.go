package state

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationCommonDeploymentMutationWaitPreservesSiblingRenewal(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete", "register", "allocate", "rename", "rename-namespace"} {
		t.Run(operation, func(t *testing.T) {
			f := publicationEnvironments(t, false)
			d, r, now := f.d, f.project, f.now
			sibling := commonDeploymentRenewingSibling(t, f)
			scope := DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}
			current, err := d.GetProjectConfiguration(t.Context(), r.TeamID, r.ProjectKey, r.ActorID, "production")
			if err != nil {
				t.Fatal(err)
			}
			registration, _ := managementRegistration(t, scope, now)
			var allocation AllocateServiceRequest
			var publisher PublisherIdentity
			if operation == "allocate" {
				publisher = f.namespace(t).PublisherIdentity
				allocation = temporaryRequest(t)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			gate, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, gate)
			if _, err := controlstatedb.New(gate).LockAppliedProject(ctx,
				controlstatedb.LockAppliedProjectParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey}); err != nil {
				t.Fatal(err)
			}
			if operation == "allocate" {
				if err := lockCommonOperation(ctx, gate, "service-allocation", publisher.ID, publisher.GrantID, allocation.Invocation); err != nil {
					t.Fatal(err)
				}
			}
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			done := make(chan error, 1)
			workers.Go(func() {
				var err error
				switch operation {
				case "create":
					_, err = d.CreateDeployment(ctx, CreateDeploymentRequest{
						DeploymentScope: scope, Name: "created", IdempotencyKey: "created",
						Targets: map[string]DeploymentTarget{"web": {Address: "http://localhost:3001"}}, Now: now,
					})
				case "update":
					_, err = d.UpdateDeployment(ctx, UpdateDeploymentRequest{
						DeploymentScope: scope, Selector: f.production.ID, ExpectedRevision: f.production.Revision,
						Targets: map[string]DeploymentTarget{"db": {Address: "database.internal:5433"}}, Now: now,
					})
				case "delete":
					err = d.DeleteDeployment(ctx, scope, f.production.ID, f.production.Revision, now)
				case "register":
					_, err = d.RegisterDeploymentCredential(ctx, registration)
				case "allocate":
					_, err = d.AllocatePublisherService(ctx, publisher, allocation, now)
				case "rename":
					_, err = d.RenameDeployment(ctx, r.TeamID, r.ProjectKey, "production", "renamed", r.ActorID, current.Revision, now)
				case "rename-namespace":
					_, err = d.RenameDeploymentNamespace(ctx, RenameDeploymentNamespaceRequest{
						TeamID: r.TeamID, ProjectKey: r.ProjectKey, Deployment: f.production.ID, NamespaceLabel: "renamed",
						ActorID: r.ActorID, IdempotencyKey: "renamed", ExpectedRevision: current.Revision, Now: now,
					})
				}
				done <- err
			})
			waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
			assertCommonOperationSiblingRenewal(t, ctx, sibling)
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); err != nil {
				t.Fatal(operation, err)
			}
		})
	}
}

func commonDeploymentRenewingSibling(t *testing.T, f deploymentPublicationFixture) servicePublicationFixture {
	t.Helper()
	base := servicePublicationFixture{
		database: f.d, now: f.now,
		service: ServiceRecord{ID: f.production.Services["web"].ID, TeamID: f.project.TeamID},
		leases:  make(map[string]RelayLease),
	}
	for slot := range 2 {
		registration := relayLifecycleRegistration(fmt.Sprintf("common-deployment-%d", slot))
		registration.ConnectionCapacity = 100
		lease, err := f.d.RegisterRelay(t.Context(), registration, f.now, 48*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		base.leases[lease.RelayServiceID] = lease
	}
	sibling := base.sibling(t, "unrelated", f.now)
	sibling.start(t, "first", f.now)
	return sibling
}
