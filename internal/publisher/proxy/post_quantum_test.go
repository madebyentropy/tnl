package proxy

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
)

func TestHTTPPreflightAndReconnectRequireIndependentTargetException(t *testing.T) {
	for _, exception := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "classical exception"}[exception], func(t *testing.T) {
			var received atomic.Int32
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || r.TLS.CurveID != tls.X25519 || r.Header.Get("Authorization") != "Bearer target-test-credential" {
					t.Error("approved request lost target TLS or credentials")
				}
				received.Add(1)
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusNoContent)
			}))
			backend.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}, MinVersion: tls.VersionTLS13}
			backend.StartTLS()
			defer backend.Close()
			options := TargetOptions{RootCAs: backend.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
				Security: config.TargetSecurity{AllowClassicalTLS: exception}}
			if err := PreflightWithOptions(t.Context(), backend.URL, options); (err == nil) != exception {
				t.Fatal("preflight silently changed the target policy", err)
			}
			handler, err := New(Config{Target: backend.URL, Hostname: "service.example", TargetOptions: options,
				Mounts:        []Mount{{Prefix: "/strict", Target: backend.URL, Options: TargetOptions{RootCAs: options.RootCAs}}},
				ResolveTarget: func(*http.Request) (string, string, error) { return backend.URL, "captured-target", nil }})
			if err != nil {
				t.Fatal(err)
			}
			defer handler.Close()
			for range 2 {
				for _, path := range []string{"/", "/strict"} {
					request := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader("private application body"))
					request.Host = "service.example"
					request.TLS = &tls.ConnectionState{ServerName: "service.example"}
					request.Header.Set("Authorization", "Bearer target-test-credential")
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					want := http.StatusBadGateway
					if exception && path == "/" {
						want = http.StatusNoContent
					}
					if response.Code != want {
						t.Fatal("HTTP request or mount bypassed its captured target policy", path, response.Code, want)
					}
				}
			}
			want := int32(0)
			if exception {
				want = 2
			}
			if received.Load() != want {
				t.Fatal("refused target received application credentials", received.Load(), want)
			}
		})
	}
}
