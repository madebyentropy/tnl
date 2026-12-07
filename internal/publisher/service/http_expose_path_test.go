package service

import (
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/ippolicy"
	"github.com/madebyentropy/tnl/internal/publisher/httpaccess"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestServiceHTTPExposePathApproval(t *testing.T) {
	cfg, control := lifecycleFixture(t)
	approved, err := control.GetPublisherService(t.Context(), cfg.ServiceID, "")
	if err != nil {
		t.Fatal(err)
	}
	approved.Protocol, approved.Endpoint.Port = controlv1.ServiceProtocolHTTP, 443
	for _, setting := range []*bool{nil, new(false), new(true)} {
		approved.HttpExposePath = setting
		prepared, err := newManagedPrepared(control.prep, approved, cfg)
		want := setting != nil && *setting
		if err != nil || prepared.httpExposePath != want {
			t.Fatal("publisher lost the approved response path setting", setting, err)
		}
		if setting != nil {
			*setting = !*setting
			if prepared.httpExposePath != want {
				t.Fatal("publisher retained a mutable approval")
			}
		}
	}
	approved.Protocol = controlv1.Tcp
	if _, err := newManagedPrepared(control.prep, approved, cfg); err == nil {
		t.Fatal("non-HTTP service accepted HTTP response path settings")
	}
}

func TestServiceHTTPExposePathNeverBypassesVisitorAccess(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, inline := range []bool{false, true} {
			for _, test := range []struct {
				name                                           string
				expose, anonymous, verified, invalid, deniedIP bool
				status                                         int
				details                                        bool
			}{
				{name: "anonymous default", anonymous: true, status: 200},
				{name: "anonymous opt-in", anonymous: true, expose: true, status: 200, details: true},
				{name: "verified default", verified: true, status: 200, details: true},
				{name: "restricted opt-in", expose: true, status: 403},
				{name: "invalid proof opt-in", anonymous: true, expose: true, invalid: true, status: 403},
				{name: "excluded source opt-in", anonymous: true, expose: true, deniedIP: true, status: 403},
			} {
				t.Run(map[bool]string{false: "h1", true: "h2"}[h2]+"/"+map[bool]string{false: "proxy", true: "inline"}[inline]+"/"+test.name, func(t *testing.T) {
					var calls atomic.Int64
					client, policy, update, token := serviceHTTPConfiguredFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						calls.Add(1)
						w.Header().Set("Tnl-Publisher-Version", "forged")
						_, _ = io.WriteString(w, "application")
					}), h2, inline, func(frontend *HTTP) { frontend.ExposePath = test.expose })
					if test.anonymous {
						update.Anonymous = true
						update.View.VisitorPolicyRevision++
						update.View.ObservedAt, update.View.ValidUntil = time.Now(), time.Now().Add(10*time.Second)
						if test.deniedIP {
							deny, err := ippolicy.New([32]byte{1}, nil)
							if err != nil {
								t.Fatal(err)
							}
							update.IP = &deny
						}
						if err := policy.Apply(policy.Begin(), update); err != nil {
							t.Fatal(err)
						}
					}
					request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://preview.example.test/", nil)
					if err != nil {
						t.Fatal(err)
					}
					if test.verified {
						request.Header.Set(httpaccess.VisitorTokenHeader, token.Reveal())
					}
					if test.invalid {
						request.Header.Set(httpaccess.VisitorTokenHeader, "invalid")
					}
					response, err := client.Do(request)
					if err != nil {
						t.Fatal(err)
					}
					body, readErr := io.ReadAll(response.Body)
					closeErr := response.Body.Close()
					if readErr != nil || closeErr != nil {
						t.Fatal(readErr, closeErr)
					}
					version := response.Header.Get("Tnl-Publisher-Version")
					if response.StatusCode != test.status || (version != "") != test.details || version == "forged" {
						t.Fatal("path opt-in changed access or exposed forged metadata", response.Status, version)
					}
					if test.status == http.StatusOK {
						if calls.Load() != 1 || string(body) != "application" {
							t.Fatal("application response changed", calls.Load(), string(body))
						}
					} else if calls.Load() != 0 {
						t.Fatal("denied request reached the app")
					}
				})
			}
		}
	}
}
