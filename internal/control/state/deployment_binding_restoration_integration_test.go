package state

import (
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentBindingRestoredForeignKeyAndSiblingGrants(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "restored_deployment_binding")
	ctx := t.Context()
	r := appliedProjectRequest(t, d, now)
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"db": {Protocol: "postgres", Target: "production.internal:5432", Access: &ProjectServiceAccess{Team: true}},
	}}
	r = selectedProjectRequest(r, "production")
	host := pairPublicationHost(t, d, &r)
	productionProject, err := d.PushEnvironment(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	stagingRequest := r
	stagingRequest.Deployment, stagingRequest.ExpectedRevision = "staging", productionProject.Revision
	stagingRequest.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}, Services: map[string]ProjectServiceConfiguration{
		"db": {Protocol: "postgres", Target: "staging.internal:5432", Access: &ProjectServiceAccess{Team: true}},
	}}
	installation := testInstallation(stagingRequest, "staging", "ecs")
	stagingHost := publicationHost{installation, approveTestInstallation(t, d, stagingRequest, installation)}
	stagingRequest.Via = installation.Name
	current, err := d.PushEnvironment(ctx, stagingRequest)
	if err != nil {
		t.Fatal(err)
	}
	scope := DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID}
	production, err := d.GetDeployment(ctx, scope, "production")
	if err != nil {
		t.Fatal(err)
	}
	staging, err := d.GetDeployment(ctx, scope, "staging")
	if err != nil {
		t.Fatal(err)
	}
	productionID, stagingID := production.Services["db"].ID, staging.Services["db"].ID
	if productionID == "" || stagingID == "" || productionID == stagingID {
		t.Fatal("same logical service name did not produce two isolated bindings")
	}
	prod, prodEnv := host.assigned(t, d, r, false)
	stage, stageEnv := stagingHost.assigned(t, d, stagingRequest, false)
	if len(prodEnv.Services) != 1 || prodEnv.Services[0].Service != "db" || prodEnv.Services[0].ServiceID != productionID ||
		len(stageEnv.Services) != 1 || stageEnv.Services[0].Service != "db" || stageEnv.Services[0].ServiceID != stagingID {
		t.Fatal("publisher was assigned another environment's service")
	}
	// both records and both publishers are real. this mutation must fail on
	// their composite foreign key, not on a missing or fabricated identity.
	_, err = d.pool.Exec(ctx, `UPDATE control.integration_publisher_scopes
		SET assignment_id=$2 WHERE publisher_identity_id=$1`, prod.ID, stageEnv.AssignmentID)
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23503" {
		t.Fatalf("cross-deployment publisher rebinding error = %v, want 23503", err)
	}
	var visitorGrant, publisherGrant string
	if err := d.pool.QueryRow(ctx, `SELECT binding.visitor_grant_id,assignment.grant_id
		FROM control.applied_project_services binding
		JOIN control.integration_assignments a ON a.environment_id=binding.deployment_id AND a.revoked_at IS NULL
		JOIN control.integration_publisher_scopes assignment ON assignment.assignment_id=a.id
		WHERE binding.service_id=$1 AND assignment.publisher_identity_id=$2`,
		stagingID, stage.ID).Scan(&visitorGrant, &publisherGrant); err != nil ||
		visitorGrant == "" || publisherGrant != stage.GrantID {
		t.Fatal("sibling fixture lacks visitor and publisher grants", err)
	}
	r.ExpectedRevision = current.Revision
	r.Configuration = ProjectConfiguration{Settings: &DeploymentSettings{}}
	if _, err := d.PushEnvironment(ctx, r); err != nil {
		t.Fatal("isolated production removal failed", err)
	}
	q := controlstatedb.New(d.pool)
	removed, err := q.ListDeploymentPublisherServices(ctx, production.ID)
	if err != nil || len(removed) != 0 {
		t.Fatal("removed production binding survived", err)
	}
	remaining, err := q.ListDeploymentPublisherServices(ctx, staging.ID)
	if err != nil || len(remaining) != 1 || remaining[0].ServiceID.String != stagingID ||
		remaining[0].VisitorGrantID.String != visitorGrant {
		t.Fatal("removal changed the sibling binding or visitor grant identity", err)
	}
	var active bool
	if err := d.pool.QueryRow(ctx, `SELECT service.enabled AND service.deleted_at IS NULL
		AND visitor.revoked_at IS NULL AND publisher.revoked_at IS NULL
		AND EXISTS(SELECT 1 FROM control.publisher_service_permission($4,$3,service.id,$5))
		FROM control.services service
		JOIN control.visitor_grants visitor ON visitor.id=$2 AND visitor.service_id=service.id
		JOIN control.publisher_grants publisher ON publisher.id=$3
		WHERE service.id=$1`, stagingID, visitorGrant, publisherGrant,
		stage.ID, now).Scan(&active); err != nil || !active {
		t.Fatal("isolated removal revoked the sibling service or its actual grants", active, err)
	}
	assignments, err := d.AssignedEnvironment(ctx, stage.Token, now)
	if err != nil || !reflect.DeepEqual(assignments, stageEnv) {
		t.Fatal("isolated removal changed the sibling publisher's current assignments", err)
	}
}
