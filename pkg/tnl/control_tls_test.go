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

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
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
			enrollment, err := opaqueid.New(opaqueid.PublisherEnrollmentPrefix)
			if err != nil {
				t.Fatal(err)
			}
			options := Options{AllowClassicalControlTLS: allow, EnrollmentKey: enrollment + ".fixture-secret",
				ServerURL: server.URL, HTTPClient: server.Client(), StateProtection: ProtectionFile,
				StateDir: filepath.Join(t.TempDir(), "state")}
			if _, err := PreparePublisherIdentity(t.Context(), options); err == nil {
				t.Fatal("unavailable fixture unexpectedly enrolled a publisher")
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
