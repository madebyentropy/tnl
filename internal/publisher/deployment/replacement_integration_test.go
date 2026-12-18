package deployment

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	controlauthority "github.com/madebyentropy/tnl/internal/control/api/authority"
	controlpublic "github.com/madebyentropy/tnl/internal/control/api/public"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// the installation survives. a replacement recovers the assignment without
// importing a previous process key, grant or task-local database.
func TestIntegrationPublisherIdentitySurvivesTaskStateDeletion(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx := t.Context()
	url := testutil.NewDisposablePostgresDatabaseURL(t, "publisher_replacement")
	if err := state.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	d, err := state.Open(ctx, url, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	session, err := controltest.Session(ctx, d, "example.test", time.Hour, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	team, actor := session.Identity.PersonalTeamID, session.Identity.Identity.ID
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	handler, err := controlpublic.NewHandler(controlpublic.Config{ControlURL: server.URL}, controlpublic.DatabaseStores(d), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := controlauthority.Register(handler, controlauthority.Config{ControlURL: server.URL}, d); err != nil {
		t.Fatal(err)
	}
	var enrollments atomic.Int64
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/enroll") || strings.Contains(r.URL.Path, "/publisher-enrollments") {
			enrollments.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	host := Host{StateDir: filepath.Join(t.TempDir(), "paired"), Name: "office", HTTPClient: server.Client()}
	pairing, err := host.Pair(ctx, server.URL, team, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApproveIntegration(ctx, team, actor, pairing.Setup.Reference, time.Now()); err != nil {
		t.Fatal(err)
	}
	saved, err := d.PushEnvironment(ctx, state.ApplyProjectConfigurationRequest{
		TeamID: team, ActorID: actor, ProjectKey: "shop", SourceFingerprint: strings.Repeat("a", 64), Now: time.Now(),
		Deployment: "production", Via: host.Name, ServiceDeclarations: map[string]string{"api": "http"},
		Configuration: state.ProjectConfiguration{Settings: &state.DeploymentSettings{},
			Services: map[string]state.ProjectServiceConfiguration{"api": {Target: "api.internal:3000"}}},
	})
	if err != nil || len(saved.Services) != 1 {
		t.Fatal("push", err)
	}
	seen := map[string]bool{}
	var original controlv1.DeploymentPublisherServiceAssignment
	for replacement := range 3 {
		taskDir := filepath.Join(t.TempDir(), "task")
		r, err := host.Runtime(ctx, HostCertificates{Directory: taskDir})
		if err != nil || r.Reference != pairing.Setup.Reference {
			t.Fatal("lost pairing", err)
		}
		_, key, err := publisherproof.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		lease, err := r.register(ctx, key)
		if err != nil || len(lease.Assignments) != 1 || lease.Assignments[0].AssignmentId != saved.AssignmentID {
			t.Fatal("lost the assignment", err)
		}
		grant := lease.Assignments[0].GrantId
		for _, id := range []string{lease.PublisherIdentityId, lease.DisplayId, lease.KeyId, grant} {
			if seen[id] || id == "" {
				t.Fatal("replacement reused a process identity or grant")
			}
			seen[id] = true
		}
		again, err := r.register(ctx, key)
		if err != nil || again.PublisherIdentityId != lease.PublisherIdentityId || !reflect.DeepEqual(again.Assignments, lease.Assignments) {
			t.Fatal("registration retry changed authority", err)
		}
		_, other, err := publisherproof.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = r.Authority.ExchangePublisherAssertion(ctx, lease.PublisherIdentityId, grant, lease.KeyId, other); err == nil {
			t.Fatal("a different process key exercised the grant")
		}
		token, err := r.Authority.ExchangePublisherAssertion(ctx, lease.PublisherIdentityId, grant, lease.KeyId, key)
		if err != nil {
			t.Fatal(err)
		}
		env, err := r.Control.GetAssignedEnvironment(ctx, token)
		if err != nil || env.AssignmentId != saved.AssignmentID || len(env.Services) != 1 {
			t.Fatal("assigned environment", err)
		}
		service := env.Services[0]
		if service.GrantId != grant || service.ServiceId != saved.Services[0].ServiceID || service.TrustRevision < 1 ||
			service.Configuration.Protocol == nil || *service.Configuration.Protocol != controlv1.ServiceProtocolHTTP {
			t.Fatal("wrong service, grant, protocol or trust revision")
		}
		service.GrantId = ""
		if replacement == 0 {
			original = service
		} else if !reflect.DeepEqual(service, original) {
			t.Fatal("replacement changed the saved target")
		}
		if err := os.RemoveAll(taskDir); err != nil {
			t.Fatal(err)
		}
		if err := d.RevokePublisherIdentity(ctx, team, lease.PublisherIdentityId, actor, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Control.GetAssignedEnvironment(ctx, token); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
			t.Fatal("revoked process could still read the assignment", err)
		}
		if _, err := r.register(ctx, key); !errors.Is(err, clientcontrol.ErrUnauthenticated) {
			t.Fatal("revoked key resumed its lease", err)
		}
	}
	if enrollments.Load() != 0 {
		t.Fatal("replacement attempted enrollment")
	}
}
