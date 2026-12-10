//go:build !js

package httpclient_test

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/transport/controlauth"
	processv1 "github.com/madebyentropy/tnl/pkg/api/control/private/process/v1"
)

func TestNativeAPIClientsRejectClassicalTLSBeforeCredentials(t *testing.T) {
	for _, api := range []string{"control", "authority", "process_enrollment"} {
		for _, test := range []struct{ hybrid, allow bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
			hybrid := test.hybrid
			mode := "classical"
			if hybrid {
				mode = "hybrid"
			}
			if test.allow {
				mode += "/allow_classical"
			}
			t.Run(api+"/"+mode, func(t *testing.T) {
				var admitted atomic.Int32
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					admitted.Add(1)
					wantGroup := tls.X25519MLKEM768
					if !hybrid && test.allow && api != "process_enrollment" {
						wantGroup = tls.X25519
					}
					if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != wantGroup {
						t.Error("API received credentials without the required TLS")
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					switch api {
					case "control":
						if r.Header.Get("Authorization") != "Bearer fixture-access" {
							t.Error("control request lost its access token")
						}
					case "authority":
						if !strings.Contains(string(body), "fixture-refresh") {
							t.Error("authority request lost its refresh token")
						}
					case "process_enrollment":
						if r.Header.Get("Authorization") != "Bearer fixture-enrollment" {
							t.Error("process request lost its enrollment credential")
						}
					}
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"code":"unavailable","status":503,"title":"fixture unavailable"}`)
				}))
				server.Config.ErrorLog = log.New(io.Discard, "", 0)
				server.TLS = &tls.Config{}
				if !hybrid {
					server.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
				}
				server.StartTLS()
				defer server.Close()
				ctx := httpclient.WithClassicalControlTLS(t.Context(), test.allow)
				var err error
				switch api {
				case "control":
					client, setupErr := clientcontrol.New(server.URL, server.Client(), "fixture-access")
					if setupErr != nil {
						t.Fatal(setupErr)
					}
					_, err = client.GetService(ctx, "svc_fixture")
				case "authority":
					client, setupErr := clientauthority.New(server.URL, server.Client(), "")
					if setupErr != nil {
						t.Fatal(setupErr)
					}
					_, err = client.Refresh(ctx, "fixture-refresh")
				case "process_enrollment":
					client, setupErr := controlauth.New(server.URL, "fixture-enrollment", server.Client())
					if setupErr != nil {
						t.Fatal(setupErr)
					}
					_, err = client.Enroll(ctx, processv1.ProcessEnrollmentRequest{})
				}
				if err == nil {
					t.Fatal("fixture unavailable response unexpectedly succeeded")
				}
				want := int32(0)
				if hybrid || test.allow && api != "process_enrollment" {
					want = 1
				}
				if admitted.Load() != want {
					t.Fatalf("credential-bearing API requests=%d, want %d", admitted.Load(), want)
				}
			})
		}
	}
}
