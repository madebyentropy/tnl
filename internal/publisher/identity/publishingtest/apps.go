package publishingtest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// AppControl verifies the paired host, each disposable signing key and
// app-only environment reads. it never grants a service or starts a relay.
func AppControl(t *testing.T) string {
	t.Helper()
	const ref = "setup_0123456789abcdefghijkl"
	const grant = "pgrant_0123456789abcdefghijkl"
	const key = "pkey_0123456789abcdefghijkl"
	scope := controlv1.IntegrationPublisherAssignment{AssignmentId: "ia_0123456789abcdefghijkl", GrantId: grant,
		EnvironmentId: "dpl_0123456789abcdefghijkl", Project: "example", Name: "production"}
	var mu sync.Mutex
	var installation integrationproof.Installation
	processes := map[string]publisherproof.PublicKey{}
	seen := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		origin := "http://" + r.Host
		reply := func(value any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(value)
		}
		reject := func() {
			t.Error("unexpected publisher request", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		}
		switch r.URL.Path {
		case "/v1/discovery":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
				reject()
				return
			}
			reply(controlv1.ControlDiscovery{BrowserLoginAvailable: new(false)})
		case "/v1/integration-setups":
			var report controlv1.IntegrationInstallation
			if json.NewDecoder(r.Body).Decode(&report) != nil || installation.ResourceID != "" {
				reject()
				return
			}
			var err error
			installation, err = integrationproof.VerifyHostInstallation(origin, report, time.Now())
			if err != nil || report.Team != "acme" || report.Spec.Name != "office" {
				reject()
				return
			}
			reply(controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/host/" + ref, ApproveBefore: time.Now().Add(time.Hour)})
		case "/v1/publisher/integrations":
			var body controlv1.IntegrationPublisherRequest
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Reference != ref {
				reject()
				return
			}
			pub, until, err := integrationproof.VerifyProcess(origin, body, time.Now())
			if err != nil {
				reject()
				return
			}
			id, at, err := integrationproof.VerifyHostPublisher(origin, body, pub, installation.ResourceID, time.Now())
			if err != nil || seen[id] || body.App == nil {
				reject()
				return
			}
			if body.App.Team != "acme" || body.App.Project != scope.Project || body.App.Environment != scope.Name {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			seen[id] = true
			if signed := until.Add(-publisherproof.AssertionLifetime); signed.Before(at) {
				at = signed
			}
			publisher, err := opaqueid.New(opaqueid.PublisherIdentityPrefix)
			if err != nil {
				reject()
				return
			}
			processes[publisher] = pub
			reply(controlv1.IntegrationPublisherLease{Team: "acme", TeamId: "tm_0123456789abcdefghijkl", KeyId: key, PublisherIdentityId: publisher,
				DisplayId: "p-abcdefghijkl", ExpiresAt: at.Add(2 * time.Minute), Assignments: []controlv1.IntegrationPublisherAssignment{scope}})
		case "/v1/publisher-token":
			var body authorityv1.PublisherTokenRequest
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.GrantId != grant || processes[body.ClientId] == nil {
				reject()
				return
			}
			if _, err := publisherproof.Verify(body.ClientAssertion, body.ClientId, key, grant, origin+r.URL.Path, processes[body.ClientId], time.Now()); err != nil {
				reject()
				return
			}
			reply(authorityv1.PublisherTokenResponse{AccessToken: "app-access", TokenType: "Bearer", GrantId: grant, ExpiresIn: 60})
		case "/v1/publisher/environment":
			if r.Header.Get("Authorization") != "Bearer app-access" || r.URL.RawQuery != "" {
				reject()
				return
			}
			reply(controlv1.AssignedEnvironment{AssignmentId: scope.AssignmentId, EnvironmentId: scope.EnvironmentId, Project: scope.Project,
				Name: scope.Name, Revision: 1, Services: []controlv1.DeploymentPublisherServiceAssignment{}})
		default:
			reject()
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}
