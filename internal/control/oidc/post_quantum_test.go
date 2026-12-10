package oidc

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	"golang.org/x/oauth2"
)

func TestOIDCTokenEndpointRequiresHybridTLSBeforeCodeAndSecret(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		mode := "classical"
		if hybrid {
			mode = "hybrid"
		}
		t.Run(mode, func(t *testing.T) {
			certificate := visitorfixture.Certificate(t, "accounts.example.test")
			var redeemed atomic.Int32
			token := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redeemed.Add(1)
				if r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.DidResume {
					t.Error("OIDC code or client secret reached a non-hybrid peer")
				}
				if err := r.ParseForm(); err != nil || r.Form.Get("code") != "fixture-one-use-code" ||
					r.Form.Get("client_secret") != "fixture-client-secret" {
					t.Error("OIDC token request lost its code or secret")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			}))
			token.Config.ErrorLog = log.New(io.Discard, "", 0)
			token.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			if !hybrid {
				token.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			token.StartTLS()
			defer token.Close()
			_, port, _ := net.SplitHostPort(token.Listener.Addr().String())
			tokenURL := "https://accounts.example.test:" + port + "/token"
			var issuer string
			var discovered atomic.Int32
			discovery := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				discovered.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
					"token_endpoint": tokenURL, "jwks_uri": issuer + "/keys",
					"id_token_signing_alg_values_supported": []string{"RS256"},
					"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
				})
			}))
			discovery.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			discovery.StartTLS()
			defer discovery.Close()
			_, port, _ = net.SplitHostPort(discovery.Listener.Addr().String())
			issuer = "https://accounts.example.test:" + port
			transport := &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: visitorfixture.Roots(t, certificate)},
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					_, port, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
				},
			}
			server, err := NewServer(ServerConfig{Issuer: issuer, ClientID: "fixture-client",
				ClientSecret: "fixture-client-secret", Scopes: []string{"openid"},
				RedirectURL: "https://control.example.test/callback", HTTPClient: &http.Client{Transport: transport}})
			if err != nil {
				t.Fatal(err)
			}
			defer server.verifier.httpClient.CloseIdleConnections()
			ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
			_, err = server.Redeem(ctx, "fixture-one-use-code", strings.Repeat("n", 43), oauth2.GenerateVerifier())
			wantError, wantRedeemed := ErrUnavailable, int32(0)
			if hybrid {
				wantError, wantRedeemed = ErrUnauthenticated, 1
			}
			if !errors.Is(err, wantError) || discovered.Load() != 1 || redeemed.Load() != wantRedeemed {
				t.Fatalf("OIDC boundary: discovery=%d token=%d error=%v", discovered.Load(), redeemed.Load(), err)
			}
		})
	}
}
