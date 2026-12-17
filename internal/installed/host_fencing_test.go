package installed

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestInstalledHostRenewalConflictBlocksOnlyThatInstallation(t *testing.T) {
	const first = "0123456789abcdefghijkl"
	const second = "abcdefghijkl0123456789"
	var mu sync.Mutex
	installations := map[string]string{}
	keys := map[string][]string{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		origin := "https://" + req.Host
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch req.URL.Path {
		case "/v1/integration-setups":
			var body controlv1.IntegrationInstallation
			if json.NewDecoder(req.Body).Decode(&body) != nil {
				t.Error("invalid setup")
				w.WriteHeader(400)
				return
			}
			proof, err := integrationproof.VerifyHostInstallation(origin, body, time.Now())
			if err != nil {
				t.Error(err)
				w.WriteHeader(403)
				return
			}
			ref := "setup_" + first
			if body.Spec.Name == "store" {
				ref = "setup_" + second
			}
			installations[ref] = proof.ResourceID
			_ = json.NewEncoder(w).Encode(controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/host/" + ref, ApproveBefore: time.Now().Add(time.Hour)})
		case "/v1/publisher/integrations":
			var body controlv1.IntegrationPublisherRequest
			if json.NewDecoder(req.Body).Decode(&body) != nil {
				t.Error("invalid registration")
				w.WriteHeader(400)
				return
			}
			pub, _, err := integrationproof.VerifyProcess(origin, body, time.Now())
			_, _, hostErr := integrationproof.VerifyHostPublisher(origin, body, pub, installations[body.Reference], time.Now())
			if err != nil || hostErr != nil {
				t.Error("wrong process or installation", err, hostErr)
				w.WriteHeader(403)
				return
			}
			id, lifetime := second, time.Minute
			keys[body.Reference] = append(keys[body.Reference], body.PublicKey)
			if body.Reference == "setup_"+first {
				id, lifetime = first, 4*time.Second
				if len(keys[body.Reference]) > 1 {
					serverhttp.WriteProblem(w, http.StatusConflict, "conflict", "registration replaced", "")
					return
				}
			}
			_ = json.NewEncoder(w).Encode(controlv1.IntegrationPublisherLease{
				TeamId: "tm_" + id, KeyId: "pkey_" + id, PublisherIdentityId: "pub_" + id, DisplayId: "p-abcdefghijkl",
				Assignments: []controlv1.IntegrationPublisherAssignment{}, ExpiresAt: time.Now().Add(lifetime),
			})
		default:
			t.Error("unexpected request", req.URL.Path)
			http.NotFound(w, req)
		}
	}))
	defer server.Close()
	original := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = original }()
	r := userRegistry(t)
	root := filepath.Join(t.TempDir(), "hosts")
	install := func(name, team string) Job {
		t.Helper()
		h := deployment.Host{Name: name, StateDir: root}
		if _, err := h.Pair(t.Context(), server.URL, team, ""); err != nil {
			t.Fatal(err)
		}
		job, err := r.InstallHost(t.Context(), h, deployment.HostCertificates{}, false)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	office, store := install("office", "acme"), install("store", "other")
	cancel, done := startEngine(t, Engine{Registry: r, PollInterval: 5 * time.Millisecond, RetryMin: 5 * time.Millisecond, RetryMax: 10 * time.Millisecond})
	defer joinEngine(t, cancel, done)
	status := func(job Job) Status {
		t.Helper()
		current, err := r.ResolveJob(t.Context(), job.ID)
		if err != nil {
			t.Fatal(err)
		}
		return current.Status
	}
	await(t, func() bool { return status(office).State == JobReady && status(store).State == JobReady })
	await(t, func() bool { return status(office).State == JobBlocked })
	if err := r.Stop(t.Context(), store.ID); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return status(store).State == JobStopped })
	if err := r.Start(t.Context(), store.ID); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return status(store).State == JobReady })
	if s := status(office); s.State != JobBlocked || s.Failure != string(failure.ServerConflict) || s.Attempts != 1 {
		t.Fatal("supervisor retried the replaced publisher", s)
	}
	mu.Lock()
	defer mu.Unlock()
	a, b := keys[office.Integration.Reference], keys[store.Integration.Reference]
	if len(a) != 2 || a[0] != a[1] || len(b) != 2 || b[0] == b[1] || a[0] == b[0] || a[0] == b[1] {
		t.Fatal("renewal changed process keys, restart reused one, or installations shared one")
	}
}
