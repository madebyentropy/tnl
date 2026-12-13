package httpaccess

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/policy/applicationlimits"
	"github.com/madebyentropy/tnl/internal/publisher/httpcache"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	"github.com/madebyentropy/tnl/internal/transport/httpstream"
)

func TestNetworkPathResponseDetailsRequireBoundVerifiedPermission(t *testing.T) {
	for _, test := range []struct {
		name    string
		prepare func(*http.Request, visitortoken.Token)
		details bool
		cause   error
	}{
		{name: "anonymous"},
		{name: "sign-in cookie alone", prepare: func(r *http.Request, _ visitortoken.Token) {
			r.AddCookie(&http.Cookie{Name: BrowserCookieName, Value: visitorfixture.BrowserCookie})
		}},
		{name: "application authorization alone", prepare: func(r *http.Request, _ visitortoken.Token) {
			r.Header.Set("Authorization", "Bearer application-only")
		}},
		{name: "spoofed diagnostics", prepare: func(r *http.Request, _ visitortoken.Token) {
			r.Header.Set("Tnl-Verified", "true")
			r.Header.Set("Tnl-Service-Id", "forged")
			r.Header.Set("Tnl-Publisher-Rtt-Ms", "999")
		}},
		{name: "verified bearer", details: true, prepare: func(r *http.Request, token visitortoken.Token) {
			r.Header.Set(VisitorTokenHeader, token.Reveal())
		}},
		{name: "verified cookie", details: true, prepare: func(r *http.Request, token visitortoken.Token) {
			r.AddCookie(&http.Cookie{Name: VisitorTokenCookie, Value: token.Reveal()})
		}},
		{name: "invalid visitor cookie", cause: visitortoken.ErrToken, prepare: func(r *http.Request, _ visitortoken.Token) {
			r.AddCookie(&http.Cookie{Name: VisitorTokenCookie, Value: "unverified"})
		}},
		{name: "ambiguous proof", cause: visitortoken.ErrToken, prepare: func(r *http.Request, token visitortoken.Token) {
			r.Header.Set(VisitorTokenHeader, token.Reveal())
			r.AddCookie(&http.Cookie{Name: VisitorTokenCookie, Value: token.Reveal()})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy, _, token := visitorfixture.Policy(t, true)
			request := visitorfixture.Request()
			if test.prepare != nil {
				test.prepare(request, token)
			}
			request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{
				Version: 2, AccessPath: "public", ServiceID: "service", ServiceRunID: "service-run",
				ToPublisher:        observability.NetworkDirection{Delivery: "relay", ObservedAt: time.Now(), RelayRegion: "aws:us-west-1"},
				PublisherRTTMillis: 28.75, PublisherRTTObservedAt: time.Now(),
				TraceParent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
			}))
			response := httptest.NewRecorder()
			httpstream.NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, guard, _, err := AuthorizeRequest(w, r, policy, nil)
				if guard != nil {
					defer guard.Finish()
				}
				if !errors.Is(err, test.cause) {
					t.Fatal("authorization classification changed", err)
				}
				if err != nil {
					http.Error(w, "access denied", http.StatusForbidden)
					return
				}
				_, _ = w.Write([]byte("application"))
			})).ServeHTTP(response, request)
			header := response.Result().Header
			if header.Get("Tnl-Traceparent") == "" {
				t.Fatal("limited response lost correlation")
			}
			if test.details {
				if header.Get("Tnl-Service-Id") != "service" || header.Get("Tnl-Service-Run-Id") != "service-run" ||
					header.Get("Tnl-To-Publisher-Relay-Region") != "aws:us-west-1" || header.Get("Tnl-Publisher-Version") == "" ||
					header.Get("Tnl-Publisher-Rtt-Ms") != "28.750" {
					t.Fatal("verified visitor lacks full details", header)
				}
			} else {
				for _, name := range []string{"Tnl-Service-Id", "Tnl-Service-Run-Id", "Tnl-To-Publisher-Relay-Region", "Tnl-Publisher-Version", "Tnl-Publisher-Rtt-Ms"} {
					if header.Get(name) != "" {
						t.Fatal("unverified visitor received full details", name, header)
					}
				}
			}
		})
	}
}

func TestNetworkPathResponseBindFailureDoesNotEnableDetails(t *testing.T) {
	base, armed, checks := time.Now(), false, 0
	policy, _, token := visitorfixture.PolicyClock(t, false, func() time.Time {
		if armed {
			checks++
			if checks > 1 {
				return base.Add(time.Minute)
			}
		}
		return base
	})
	request := visitorfixture.Request()
	request.Header.Set(VisitorTokenHeader, token.Reveal())
	request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{ServiceID: "private-service"}))
	armed = true
	response := httptest.NewRecorder()
	httpstream.NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization, guard, _, err := AuthorizeRequest(w, r, policy, nil)
		if guard != nil || !authorization.Permission().Valid() || !errors.Is(err, visitortoken.ErrPolicy) {
			t.Fatal("expected verified signature followed by a failed current-policy bind", err)
		}
		w.WriteHeader(http.StatusForbidden)
	})).ServeHTTP(response, request)
	header := response.Result().Header
	if header.Get("Tnl-Service-Id") != "" || header.Get("Tnl-Publisher-Version") != "" {
		t.Fatal("signature alone enabled diagnostics after policy binding failed", header)
	}
}

func TestNetworkPathResponseCacheUsesCurrentVisitorAndObservation(t *testing.T) {
	for _, proxied := range []bool{false, true} {
		t.Run(map[bool]string{false: "inline", true: "target"}[proxied], func(t *testing.T) {
			policy, _, token := visitorfixture.Policy(t, true)
			budget, err := httpcache.NewBudget(httpcache.DefaultProcessBytes)
			if err != nil {
				t.Fatal(err)
			}
			cache, err := httpcache.New(applicationlimits.HTTPCache{Enabled: true}, budget)
			if err != nil {
				t.Fatal(err)
			}
			defer cache.Close()
			var forwarded atomic.Int64
			app := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwarded.Add(1)
				w.Header().Set("Cache-Control", "public, max-age=60, immutable")
				w.Header().Set("ETag", `"app"`)
				_, _ = w.Write([]byte("app"))
			}))
			if proxied {
				target := httptest.NewServer(app)
				defer target.Close()
				transport := cache.Transport(target.Client().Transport)
				app = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r = cache.Select(r, "target", target.URL)
					location, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, target.URL, nil)
					r.URL = location.URL
					response, err := transport.RoundTrip(r)
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					for name, values := range response.Header {
						for _, value := range values {
							w.Header().Add(name, value)
						}
					}
					w.WriteHeader(response.StatusCode)
					_, _ = io.Copy(w, response.Body)
				})
			} else {
				app = cache.Handler(app)
			}
			for i, verified := range []bool{true, false, true, false} {
				request := visitorfixture.Request()
				if verified {
					request.Header.Set(VisitorTokenHeader, token.Reveal())
				}
				parent := "00-0123456789abcdef0123456789abcdef-0123456789abcde" + strconv.Itoa(i) + "-01"
				request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{
					Version: 2, AccessPath: "public", TraceParent: parent,
					ToPublisher:        observability.NetworkDirection{Delivery: "relay", ObservedAt: time.Now(), RelayRegion: "aws:us-west-1"},
					PublisherRTTMillis: float64(20 + i), PublisherRTTObservedAt: time.Now(),
				}))
				response := httptest.NewRecorder()
				httpstream.NetworkPathHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, guard, guarded, err := AuthorizeRequest(w, r, policy, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer guard.Finish()
					app.ServeHTTP(guard, guarded)
				})).ServeHTTP(response, request)
				header := response.Result().Header
				if response.Code != http.StatusOK || response.Body.String() != "app" ||
					header.Get("Cache-Control") != "public, max-age=60, immutable" || header.Get("ETag") != `"app"` {
					t.Fatal("diagnostics changed application caching or content", header, response.Body.String())
				}
				if i > 0 && header.Get("Cache-Status") != "tnl; hit" {
					t.Fatal("response did not reuse the cached application body", header)
				}
				if header.Get("Tnl-Traceparent") != parent {
					t.Fatal("cache replayed another request's trace", header)
				}
				if verified {
					if header.Get("Tnl-To-Publisher-Relay-Region") != "aws:us-west-1" ||
						header.Get("Tnl-Publisher-Rtt-Ms") != strconv.Itoa(20+i)+".000" {
						t.Fatal("cache replayed an earlier path observation", header)
					}
				} else {
					for name := range header {
						if strings.HasPrefix(strings.ToLower(name), "tnl-") && name != "Tnl-Traceparent" {
							t.Fatal("cache exposed a verified visitor's diagnostics", header)
						}
					}
				}
			}
			if forwarded.Load() != 1 {
				t.Fatal("diagnostics changed application cache reuse", forwarded.Load())
			}
		})
	}
}
