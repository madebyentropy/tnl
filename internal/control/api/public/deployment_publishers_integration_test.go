package public

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// seed an existing member for observations of previously enrolled processes.
// control no longer issues or accepts these enrollment keys over HTTP.
func historicalDeploymentMember(t *testing.T, d *state.Database, scope state.DeploymentScope, deployment string, services ...string) (controlv1.DeploymentPublisherIdentity, publisherproof.PrivateKey) {
	t.Helper()
	now := time.Now()
	enrollment, err := d.CreateDeploymentPublisherEnrollment(t.Context(), state.CreateDeploymentPublisherEnrollmentRequest{
		DeploymentScope: scope, Selector: deployment, Services: services, IdempotencyKey: "historical",
		MaxMembers: 2, Lifetime: time.Hour, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	member, err := d.RedeemScopedDeploymentPublisherEnrollment(t.Context(), enrollment.Key, public, enrollment.DeploymentID, scope.ProjectKey, now)
	if err != nil || member.DeploymentID != enrollment.DeploymentID || member.DeploymentName != deployment {
		t.Fatal("historical member lost its deployment", err)
	}
	return controlv1.DeploymentPublisherIdentity{
		TeamId: member.TeamID, ProjectKey: member.ProjectKey, DeploymentId: member.DeploymentID, DeploymentName: member.DeploymentName,
		PublisherIdentityId: member.PublisherIdentityID, KeyId: member.KeyID,
	}, private
}

func TestIntegrationDeploymentPublisherHTTPContracts(t *testing.T) {
	f := newCompanyHTTPFixture(t, "retired_deployment_publishers")
	session := f.basic("owner")
	team := session.Identity.Memberships[0].TeamId
	h, err := NewHandler(Config{ControlURL: f.server.URL, ManagedURLMode: naming.ManagedURLModeGenerated}, DatabaseStores(f.d), f.d, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.mux.Handle("/", h)
	const base = "/v1/projects/example/deployments/production"
	for _, op := range []struct{ method, path string }{
		{"POST", base + "/publisher-enrollments"},
		{"GET", base + "/publishers"},
		{"GET", base + "/publishers/pub_1234567890123456789012"},
		{"DELETE", base + "/publishers/pub_1234567890123456789012"},
		{"POST", "/v1/publisher/deployments/enroll"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), op.method, f.server.URL+op.path+"?team_id="+team,
			strings.NewReader(`{"enrollment_key":"private-old-key"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+session.AccessToken)
		req.Header.Set("Idempotency-Key", "original")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://publisher.example")
		res, err := f.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusNotFound || res.Header.Get("Access-Control-Allow-Origin") != "" ||
			bytes.Contains(body, []byte("private-old-key")) {
			t.Fatal("retired publisher operation", op, res.StatusCode, err)
		}
	}
}
