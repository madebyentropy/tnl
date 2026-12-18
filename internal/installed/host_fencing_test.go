package installed

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestInstalledHostRenewalConflictBlocksOnlyThatInstallation(t *testing.T) {
	synctest.Test(t, testInstalledHostRenewalConflict)
}

func testInstalledHostRenewalConflict(t *testing.T) {
	const first = "0123456789abcdefghijkl"
	const second = "abcdefghijkl0123456789"
	const officeLease = 4 * time.Second
	var mu sync.Mutex
	installations := map[string]string{}
	keys := map[string][]string{}
	server := transporttest.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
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
			_ = json.NewEncoder(w).Encode(controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/" + ref, ApproveBefore: time.Now().Add(time.Hour)})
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
				id, lifetime = first, officeLease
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
	}), visitorfixture.Certificate(t, "control.example.test"))
	original := http.DefaultTransport
	http.DefaultTransport = server.Transport
	defer func() { http.DefaultTransport = original }()
	r := userRegistry(t)
	root := filepath.Join(t.TempDir(), "hosts")
	install := func(name, team string) Job {
		t.Helper()
		h := deployment.Host{Name: name, StateDir: root}
		if _, err := h.Pair(t.Context(), "https://control.example.test", team, ""); err != nil {
			t.Fatal(err)
		}
		job, err := r.InstallHost(t.Context(), h, deployment.HostCertificates{}, false)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	office, store := install("office", "acme"), install("store", "other")
	engine := Engine{Registry: r, PollInterval: 200 * time.Millisecond, RetryMin: 5 * time.Millisecond, RetryMax: 10 * time.Millisecond}
	cancel, done := startEngine(t, engine)
	defer joinEngine(t, cancel, done)
	status := func(job Job) Status {
		t.Helper()
		current, err := r.ResolveJob(t.Context(), job.ID)
		if err != nil {
			t.Fatal(err)
		}
		return current.Status
	}
	synctest.Wait()
	if status(office).State != JobReady || status(store).State != JobReady {
		t.Fatal("both installations must be ready before renewal")
	}
	synctest.Sleep(officeLease / 2)
	if status(office).State != JobBlocked || status(store).State != JobReady {
		t.Fatal("renewal conflict did not isolate the replaced installation")
	}
	if err := r.Stop(t.Context(), store.ID); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if err := r.WaitStopped(ctx, store.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(t.Context(), store.ID); err != nil {
		t.Fatal(err)
	}
	synctest.Sleep(engine.PollInterval)
	if s := status(store); s.State != JobReady {
		t.Fatal("independent installation did not restart", s)
	}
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
