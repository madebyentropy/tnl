package public

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/naming"
)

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
		{"POST", "/v1/publisher/deployments/verify"},
		{"POST", "/v1/publisher/deployments/lease"},
		{"GET", "/v1/publisher/deployments/assignments"},
		{"POST", "/v1/publisher/deployments/configuration-acknowledgements"},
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
