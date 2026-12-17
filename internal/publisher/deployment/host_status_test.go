//go:build !js || !wasm

package deployment

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestHostRenewsExpiredApprovalWithoutReplacingLiveInstallation(t *testing.T) {
	ctx := t.Context()
	var reports atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := "https://" + r.Host
		var report controlv1.IntegrationInstallation
		if r.URL.Path != "/v1/integration-setups" || json.UnmarshalRead(r.Body, &report) != nil {
			t.Error("unexpected registration")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := integrationproof.VerifyHostInstallation(origin, report, time.Now()); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ref := "setup_0123456789abcdefghijkl"
		if reports.Add(1) > 1 {
			ref = "setup_abcdefghijkl0123456789"
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.MarshalWrite(w, controlv1.IntegrationReference{
			Reference: ref, SetupUrl: origin + "/setup/host/" + ref, ApproveBefore: time.Now().Add(time.Hour),
		}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	host := Host{Name: "office", StateDir: filepath.Join(t.TempDir(), "host"), HTTPClient: server.Client()}
	pair := func() (HostPairing, error) { return host.Pair(ctx, server.URL, "shop", "") }
	first, err := pair()
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.files()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := files.Write(name, data); err != nil {
			t.Fatal(err)
		}
	}
	first.Setup.ApproveBefore = time.Now().Add(-time.Minute)
	write("installation.json", first)
	old, err := host.Runtime(ctx, HostCertificates{})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := files.TryLock("process-live.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	write("process-live.json", HostProcess{State: "pending approval"})
	if _, err := pair(); !errors.Is(err, ErrHostRunning) || reports.Load() != 1 {
		t.Fatal("created a second request while the first was still in use", err)
	}
	write("process-live.json", HostProcess{Publisher: "p-abcdefghijkl", State: "waiting for services", LeaseExpiresAt: time.Now().Add(time.Minute)})
	if again, err := pair(); err != nil || again.Setup.Reference != first.Setup.Reference || reports.Load() != 1 {
		t.Fatal("replaced a registered publisher's setup URL", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := pair()
	if err != nil || replacement.Setup.Reference == first.Setup.Reference || replacement.Fingerprint != first.Fingerprint || reports.Load() != 2 {
		t.Fatal("renewal must use the original installation key and a fresh request", err)
	}
	if err := old.Serve(ctx); !errors.Is(err, ErrHostConflict) {
		t.Fatal("publisher prepared before renewal used a different installation", err)
	}
	certificates := filepath.Join(files.Path(), "certificates")
	if err := os.MkdirAll(certificates, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(certificates, "service")
	if err := os.WriteFile(record, []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := host.Unpair(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"installation.json", "installation.key"} {
		if _, err := os.Lstat(filepath.Join(files.Path(), name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unpair retained installation material", name, err)
		}
	}
	if data, err := os.ReadFile(record); err != nil || string(data) != "retained" {
		t.Fatal("unpair changed a service certificate record", err)
	}
	if _, err := SelectHost(host.StateDir, ""); !errors.Is(err, ErrHostMissing) {
		t.Fatal("retained certificates counted as a pairing", err)
	}
}

func TestHostStatusRequiresBothLiveProcessAndCurrentLease(t *testing.T) {
	ctx := t.Context()
	host := Host{Name: "office", StateDir: filepath.Join(t.TempDir(), "host")}
	files, err := host.files()
	if err != nil {
		t.Fatal(err)
	}
	key, err := hostKey(files, true)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := integrationproof.HostFingerprint(key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://control.example.test"
	const ref = "setup_0123456789abcdefghijkl"
	pair, err := json.Marshal(HostPairing{
		Server: origin, Team: "shop", Name: host.Name, Fingerprint: fingerprint,
		Setup: controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/host/" + ref},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := files.Write("installation.json", pair); err != nil {
		t.Fatal(err)
	}
	// a crash releases the process lock. other processes still hold theirs,
	// but have no current lease to back a saved ready observation.
	for _, name := range []string{"process-crashed", "process-expired", "process-missing-lease"} {
		owner, err := files.TryLock(name + ".lock")
		if err != nil {
			t.Fatal(err)
		}
		snapshot := HostProcess{Publisher: "p-abcdefghijkl", State: "ready", Ready: 1, Services: 1, LeaseExpiresAt: time.Now().Add(time.Minute)}
		switch name {
		case "process-expired":
			snapshot.LeaseExpiresAt = time.Now().Add(-time.Minute)
			defer owner.Close()
		case "process-missing-lease":
			snapshot.LeaseExpiresAt = time.Time{}
			defer owner.Close()
		}
		data, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if err := files.Write(name+".json", data); err != nil {
			t.Fatal(err)
		}
		if name == "process-crashed" {
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	status, err := host.Status(ctx)
	if err != nil || len(status.Processes) != 2 {
		t.Fatal("expected only processes with live locks", status, err)
	}
	for _, process := range status.Processes {
		if process.State != "lease expired" || process.Ready != 0 {
			t.Fatal("stale observation reported as ready", process)
		}
	}
	for _, suffix := range []string{".json", ".lock"} {
		if _, found, err := files.Read("process-crashed"+suffix, 4096); err != nil || found {
			t.Fatal("crashed process record retained", suffix, err)
		}
	}
	if err := host.Unpair(ctx); !errors.Is(err, ErrHostRunning) {
		t.Fatal("lease expiry alone allowed removal of a running installation", err)
	}
}
