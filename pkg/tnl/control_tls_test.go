package tnl

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/credentials"
)

func TestGoSDKClassicalControlTLSIsExplicitForPreparationAndOpen(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "allow_classical"}[allow], func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519 {
					t.Error("SDK control exception lost TLS 1.3")
				}
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"code":"unavailable","status":503,"title":"fixture unavailable"}`)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
			server.StartTLS()
			defer server.Close()
			options := Options{AllowClassicalControlTLS: allow,
				ServerURL: server.URL, HTTPClient: server.Client(), StateProtection: ProtectionFile,
				StateDir: filepath.Join(t.TempDir(), "state")}
			db, err := clientstate.OpenWithOptions(t.Context(), options.StateDir, clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			profile, err := db.Server(t.Context(), server.URL)
			if err != nil {
				t.Fatal(err)
			}
			session, err := opaqueid.New(opaqueid.ControlSessionPrefix)
			if err != nil {
				t.Fatal(err)
			}
			access, _, _, err := credentials.NewAccessToken()
			if err != nil {
				t.Fatal(err)
			}
			refresh, _, _, err := credentials.NewRefreshToken()
			if err != nil {
				t.Fatal(err)
			}
			if err := profile.SaveControlSession(t.Context(), clientstate.ControlSession{SessionID: session, AccessToken: access.String(),
				AccessExpiresAt: time.Now().Add(time.Hour), RefreshToken: refresh.String(), RefreshExpiresAt: time.Now().Add(24 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if _, err := PreparePublisherIdentity(t.Context(), options); err == nil {
				t.Fatal("unavailable fixture unexpectedly prepared a publisher")
			}
			if _, err := Open(t.Context(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), options); err == nil {
				t.Fatal("unavailable fixture unexpectedly opened a publication")
			}
			want := int32(0)
			if allow {
				want = 2
			}
			if requests.Load() != want {
				t.Fatalf("SDK credential-bearing requests=%d, want %d", requests.Load(), want)
			}
		})
	}
}
