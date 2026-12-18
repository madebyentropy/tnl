package state

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/observability"
)

func TestIntegrationDeploymentEnrollmentReusesOnlyValidatedBindings(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	ctx, d, now := t.Context(), f.d, f.now
	proof, key := testPublisherProof(t, f.host.installation, f.host.integration.ID, "socket", now)
	metrics := observability.New("control")
	d.Instrument(metrics)
	p, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || len(p.Assignments) != 2 {
		t.Fatal("did not receive both environments", err)
	}
	// one expiring grant per assignment, regardless of service count.
	q := controlstatedb.New(d.pool)
	grants, err := q.ListPublisherGrants(ctx, p.ID)
	if err != nil || len(grants) != len(p.Assignments) {
		t.Fatal("unexpected registration grants", len(grants), err)
	}
	for _, grant := range grants {
		var exact bool
		if err := d.pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM control.integration_publisher_scopes s
			JOIN control.integration_assignments a ON a.id=s.assignment_id
			WHERE s.publisher_identity_id=$1 AND s.integration_id=$2 AND s.grant_id=$3 AND a.revoked_at IS NULL
			AND a.environment_id=ANY($4::text[]))`, p.ID, f.host.integration.ID, grant.ID,
			[]string{f.production.ID, f.staging.ID}).Scan(&exact); err != nil || !exact ||
			grant.Kind != DeploymentCredentialGrant || grant.ServiceID.Valid || grant.RevokedAt.Valid ||
			!grant.ExpiresAt.Time.Equal(p.ExpiresAt) {
			t.Fatal("process received authority outside its assignment or lease", err)
		}
	}
	retry, err := d.RegisterIntegrationPublisher(ctx, proof, now)
	if err != nil || retry.ID != p.ID || retry.KeyID != p.KeyID || retry.DisplayID != p.DisplayID ||
		retry.TeamID != p.TeamID || retry.Team != p.Team || !retry.ExpiresAt.Equal(p.ExpiresAt) ||
		!slices.Equal(retry.Assignments, p.Assignments) {
		t.Fatal("same proof did not recover the original process and grants", err)
	}
	after, err := q.ListPublisherGrants(ctx, p.ID)
	if err != nil || !reflect.DeepEqual(after, grants) {
		t.Fatal("retry replaced or duplicated the original grants", err)
	}
	assertDurationCount(t, exportedDurationMetrics(t, metrics), "tnl_database_query_duration_seconds", "InsertPublisherGrant", "success", 2)
	for index, expected := range []Deployment{f.production, f.staging} {
		access := integrationPublisherAccess(t, d, p, index, key, now)
		env, err := d.AssignedEnvironment(ctx, access.Token, now)
		if err != nil || env.EnvironmentID != expected.ID || env.AssignmentID != p.Assignments[index].ID {
			t.Fatal("grant selected another environment", err)
		}
		if index == 0 {
			if len(env.Services) != 1 || env.Services[0].ServiceID != expected.Services["db"].ID ||
				env.Services[0].Configuration.Protocol != "postgres" || env.Services[0].GrantID != access.GrantID {
				t.Fatal("socket grant did not select the exact database binding")
			}
		} else if len(env.Services) != 0 {
			t.Fatal("socket publisher received app-owned listeners")
		}
		if _, err := d.GetServiceForPublisher(ctx, expected.Services["web"].ID, access.PublisherIdentity, now); !errors.Is(err, ErrServiceAccess) {
			t.Fatal("socket grant authorized an app-owned listener", err)
		}
	}
}
