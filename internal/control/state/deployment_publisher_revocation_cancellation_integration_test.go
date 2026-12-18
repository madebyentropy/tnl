package state

import (
	"context"
	"testing"
	"time"
)

type deploymentRevocationRunFixture struct {
	database  *Database
	directURL string
	now       time.Time
	scope     DeploymentScope
	owner     string
	manager   string
	replica   assignedPublisher
	run       ServiceRunState
}

func newDeploymentRevocationRunFixture(t *testing.T, machine bool, services ...string) deploymentRevocationRunFixture {
	t.Helper()
	return newDeploymentRevocationRunFixtureForTeam(t, machine, false, services...)
}

func newDeploymentRevocationRunFixtureForTeam(t *testing.T, machine, organization bool, services ...string) deploymentRevocationRunFixture {
	t.Helper()
	d, directURL, now := newControlStateIntegrationDatabaseWithURL(t, "deployment_revocation")
	publishRunPrerequisitesInDatabase(t, d, now, nil)
	project := appliedProjectRequest(t, d, now)
	if organization {
		team, err := d.CreateTeam(t.Context(), authorityTeamRequest(project.ActorID), now)
		if err != nil {
			t.Fatal(err)
		}
		project.TeamID = team.ID
	}
	if len(services) == 0 {
		services = []string{"db"}
	}
	project.Configuration.Services["db"] = ProjectServiceConfiguration{Protocol: "postgres", Target: "database.internal:5432"}
	project = projectServiceSelection(project, "production", services...)
	host := pairPublicationHost(t, d, &project)
	if _, err := d.PushEnvironment(t.Context(), project); err != nil {
		t.Fatal(err)
	}
	access, env := host.assigned(t, d, project, false)
	if len(env.Services) != len(services) {
		t.Fatal("fixture did not capture its assigned services")
	}
	var assignment DeploymentPublisherServiceAssignment
	for _, selected := range env.Services {
		if selected.Service == "db" {
			assignment = selected
		}
	}
	if assignment.ServiceID == "" {
		t.Fatal("fixture requires db authority for its initial run")
	}
	prepared, err := d.PrepareServiceRun(t.Context(), assignment.ServiceID, access.PublisherIdentity, "revocation",
		now, ServiceRunRequest{Metadata: ServiceMetadata{Protocol: assignment.Configuration.Protocol, PublisherPool: true, TrustRevision: assignment.TrustRevision}})
	if err != nil {
		t.Fatal(err)
	}
	run, err := d.StartServiceRun(t.Context(), assignment.ServiceID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, now)
	if err != nil {
		t.Fatal(err)
	}
	scope := DeploymentScope{TeamID: project.TeamID, ProjectKey: project.ProjectKey, ActorID: project.ActorID}
	var manager string
	if machine {
		request, private := managementRegistration(t, scope, now)
		request.Permissions = map[string][]string{"manage": services}
		credential, err := d.RegisterDeploymentCredential(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		management := managementAccess(t, d, credential, private, now)
		manager = management.ID
		scope.ActorID, scope.AccessToken = "untrusted-actor", management.Token
	}
	return deploymentRevocationRunFixture{database: d, directURL: directURL, now: now, scope: scope,
		owner: project.ActorID, manager: manager, replica: assignedPublisher{access, env}, run: run}
}

// an administrator can revoke a process. automation can remove its own
// environment, but has no authority over a shared publisher identity.
func (f deploymentRevocationRunFixture) revoke(ctx context.Context, d *Database) error {
	if f.scope.AccessToken != "" {
		return d.DeleteDeployment(ctx, f.scope, f.replica.EnvironmentID, f.replica.Revision, f.now)
	}
	return d.RevokePublisherIdentity(ctx, f.scope.TeamID, f.replica.ID, f.scope.ActorID, f.now)
}

func snapshotDeploymentRevocation(t *testing.T, ctx context.Context, d *Database, publisher string) string {
	t.Helper()
	var result string
	if err := d.pool.QueryRow(ctx, `SELECT jsonb_build_array(
		(SELECT to_jsonb(publisher) FROM control.publisher_identities publisher WHERE id=$1),
		(SELECT jsonb_agg(grant_record ORDER BY id) FROM control.publisher_grants grant_record WHERE publisher_identity_id=$1),
		(SELECT jsonb_agg(run ORDER BY id) FROM control.service_runs run WHERE publisher_identity_id=$1),
		(SELECT jsonb_agg(slot ORDER BY publisher_connection_id) FROM control.service_connection_slots slot
			WHERE service_run_id IN(SELECT id FROM control.service_runs WHERE publisher_identity_id=$1)),
		(SELECT to_jsonb(p) FROM control.integration_publishers p WHERE p.publisher_identity_id=$1),
		(SELECT jsonb_agg(a ORDER BY a.id) FROM control.integration_assignments a
			JOIN control.integration_publisher_scopes s ON s.assignment_id=a.id WHERE s.publisher_identity_id=$1),
		(SELECT jsonb_agg(event ORDER BY id) FROM control.service_audit_events event WHERE publisher_identity_id=$1))::text`,
		publisher).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestIntegrationDeploymentPublisherRevocationCancellationDuringPublication(t *testing.T) {
	for _, manager := range []string{"person", "publisher"} {
		for _, completion := range []string{"cancel", "deadline"} {
			t.Run(manager+"/"+completion, func(t *testing.T) {
				f := newDeploymentRevocationRunFixture(t, manager == "publisher")
				d := f.database
				caller, _ := openAuditAuthorityReader(t, servicePublicationFixture{database: d})
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				before := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID)
				gate, err := d.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackTestTransaction(t, gate)
				if err := holdAuditWrites(ctx, gate,
					auditWriteOwner{TeamID: text(f.scope.TeamID)}); err != nil {
					t.Fatal(err)
				}
				call, stop := context.WithCancel(ctx)
				if completion == "deadline" {
					stop()
					call, stop = context.WithTimeout(ctx, 500*time.Millisecond)
				}
				defer stop()
				workers := newIntegrationWorkers(t, cancel)
				defer workers.stop()
				done := make(chan error, 1)
				workers.Go(func() { done <- f.revoke(call, caller) })
				waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
				cause := context.DeadlineExceeded
				if completion == "cancel" {
					cause = context.Canceled
					stop()
				}
				assertPublisherRevocationInterruption(t, awaitIntegrationResult(t, ctx, done), cause)
				if after := snapshotDeploymentRevocation(t, ctx, d, f.replica.ID); after != before {
					t.Fatal("interrupted deployment revocation changed saved identity, grant, run, slot, lease, or audit facts")
				}
				if err := caller.AuthorizeConnectorPeerWatch(ctx, f.run.ServiceID, f.run.RunID,
					f.run.RunNumber, f.run.Token, f.now); err != nil {
					t.Fatal("interrupted deployment revocation leaked locks or disabled its run", err)
				}
				if err := gate.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := f.revoke(ctx, caller); err != nil {
					t.Fatal("interrupted deployment revocation retained admission or locks", err)
				}
				workers.Wait()
			})
		}
	}
}
