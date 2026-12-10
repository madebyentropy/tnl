//go:build !js

package auth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/httpclient"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestClassicalControlTLSCoversDiscoveryAuthenticationAndRefresh(t *testing.T) {
	for _, allow := range []bool{false, true} {
		name := "strict"
		if allow {
			name = "allow_classical"
		}
		t.Run(name, func(t *testing.T) {
			old, refreshed := issuedSession(t), issuedSession(t)
			refreshed.SessionId, refreshed.RefreshExpiresAt = old.SessionId, old.RefreshExpiresAt
			var discoveries, requests, refreshes atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519 {
					t.Error("compatibility request lost verified TLS 1.3")
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/discovery":
					discoveries.Add(1)
					_ = json.NewEncoder(w).Encode(controlv1.ControlDiscovery{
						Authentication: controlv1.AuthenticationFacts{Methods: []controlv1.AuthenticationFactsMethods{controlv1.Oidc},
							Oidc: &controlv1.OIDCAuthenticationFacts{Issuer: "https://identity.example", LoginFlow: controlv1.DeviceCode}},
					})
				case "/v1/auth/refresh":
					refreshes.Add(1)
					var body struct {
						RefreshToken string `json:"refresh_token"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RefreshToken != old.RefreshToken {
						t.Error("refresh credential was lost")
					}
					_ = json.NewEncoder(w).Encode(refreshed)
				default:
					count := requests.Add(1)
					token, status := old.AccessToken, http.StatusUnauthorized
					if count == 2 {
						token, status = refreshed.AccessToken, http.StatusServiceUnavailable
					}
					if r.Header.Get("Authorization") != "Bearer "+token {
						t.Error("authenticated request lost its current access token")
					}
					w.Header().Set("Content-Type", "application/problem+json")
					w.Header().Set("WWW-Authenticate", "Bearer")
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]any{"code": "unauthenticated", "title": "fixture unavailable", "status": status})
				}
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
			server.StartTLS()
			defer server.Close()
			ctx := httpclient.WithClassicalControlTLS(t.Context(), allow)
			db, err := clientstate.OpenWithOptions(ctx, filepath.Join(t.TempDir(), "state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			store, err := db.Server(ctx, server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SaveControlSession(ctx, storedSession(old)); err != nil {
				t.Fatal(err)
			}
			client, err := Authenticate(ctx, Config{ServerEndpoint: server.URL, State: db, HTTPClient: server.Client()})
			if !allow {
				if err == nil || discoveries.Load() != 0 || requests.Load() != 0 || refreshes.Load() != 0 {
					t.Fatal("strict authentication sent a request to a classical server")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			call, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if _, err := client.Control.GetService(call, "svc_fixture"); err == nil {
				t.Fatal("fixture unavailable response unexpectedly succeeded")
			}
			if discoveries.Load() != 1 || requests.Load() != 2 || refreshes.Load() != 1 {
				t.Fatalf("discovery=%d authenticated=%d refresh=%d", discoveries.Load(), requests.Load(), refreshes.Load())
			}
			saved, found, err := store.ControlSession(ctx)
			if err != nil || !found || saved.AccessToken != refreshed.AccessToken || saved.RefreshToken != refreshed.RefreshToken {
				t.Fatal("refreshed credentials were not saved", err)
			}
		})
	}
}
