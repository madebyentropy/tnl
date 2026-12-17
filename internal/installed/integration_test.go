package installed

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestHostJobRestoresOnlyPairedInstallation(t *testing.T) {
	const ref = "setup_0123456789abcdefghijkl"
	const id = "0123456789abcdefghijkl"
	keys := make(chan string, 2)
	var resource atomic.Pointer[string]
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		origin := "https://" + req.Host
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/v1/integration-setups":
			var body controlv1.IntegrationInstallation
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			proof, err := integrationproof.VerifyHostInstallation(origin, body, time.Now())
			if err != nil {
				t.Error(err)
				w.WriteHeader(403)
				return
			}
			resource.Store(&proof.ResourceID)
			_ = json.NewEncoder(w).Encode(controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/host/" + ref, ApproveBefore: time.Now().Add(time.Hour)})
		case "/v1/publisher/integrations":
			var body controlv1.IntegrationPublisherRequest
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			pub, _, err := integrationproof.VerifyProcess(origin, body, time.Now())
			_, _, proofErr := integrationproof.VerifyHostPublisher(origin, body, pub, *resource.Load(), time.Now())
			if err != nil || proofErr != nil || body.Reference != ref {
				t.Error("unexpected installation or process", err, proofErr)
				w.WriteHeader(403)
				return
			}
			select {
			case keys <- body.PublicKey:
			default:
				t.Error("unexpected registration")
				w.WriteHeader(403)
				return
			}
			_ = json.NewEncoder(w).Encode(controlv1.IntegrationPublisherLease{
				TeamId: "tm_" + id, PublisherIdentityId: "pub_" + id, KeyId: "pkey_" + id, DisplayId: "p-abcdefghijkl",
				Assignments: []controlv1.IntegrationPublisherAssignment{}, ExpiresAt: time.Now().Add(time.Minute),
			})
		default:
			t.Error("unexpected operation", req.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	original := http.DefaultTransport
	http.DefaultTransport = s.Client().Transport
	defer func() { http.DefaultTransport = original }()
	host := deployment.Host{StateDir: filepath.Join(t.TempDir(), "host"), Name: "office"}
	ctx := t.Context()
	if _, err := host.Pair(ctx, s.URL, "acme", ""); err != nil {
		t.Fatal(err)
	}
	opts := testOptions(t)
	registry, err := Open(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	job, err := registry.InstallHost(ctx, host, deployment.HostCertificates{}, true)
	if err != nil || job.Integration.Reference != ref || job.PublisherIdentityID != "" || job.GrantID != "" {
		t.Fatal("install host", err)
	}
	if err := registry.Close(); err != nil {
		t.Fatal(err)
	}
	registry, err = OpenExisting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	job, err = registry.ResolveJob(ctx, job.ID)
	if err != nil || !job.TelemetryDisabled {
		t.Fatal("restored job lost installer telemetry choice", err)
	}
	for i := range 2 {
		work, cancel := context.WithTimeout(ctx, 5*time.Second)
		engine := Engine{Registry: registry, Observe: func(_ Job, status Status) error {
			if status.State == JobReady {
				if err := host.Unpair(ctx); !errors.Is(err, deployment.ErrHostRunning) {
					t.Fatal("installed publisher lost its installation lock", err)
				}
				cancel()
			}
			return nil
		}}
		ready, err := engine.serveHost(work, job, uint64(i+1))
		cancel()
		if err != nil || !ready {
			t.Fatal("restored host did not register", err)
		}
		if status, err := host.Status(ctx); err != nil || len(status.Processes) != 0 {
			t.Fatal("stopped job retained a local process", err)
		}
	}
	if len(keys) != 2 {
		t.Fatal("missing process registrations")
	}
	first, second := <-keys, <-keys
	if first == second {
		t.Fatal("supervisor reused a process key")
	}
	other := job
	other.Server = "https://different.example.test"
	if _, err := (Engine{Registry: registry}).serveHost(ctx, other, 3); !errors.Is(err, ErrUnsafeState) {
		t.Fatal("restored a different control URL", err)
	}
	job.Integration.Reference = "setup_abcdefghijkl0123456789"
	if _, err := (Engine{Registry: registry}).serveHost(ctx, job, 3); !errors.Is(err, ErrUnsafeState) {
		t.Fatal("restored a different installation", err)
	}
}
