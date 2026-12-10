//go:build !js

package httpclient_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
)

func TestPostQuantumHTTPBeforeCredentialsAndOnReconnect(t *testing.T) {
	for _, variant := range []string{"hybrid", "classical", "tls12", "wrong_hostname", "untrusted"} {
		t.Run(variant, func(t *testing.T) {
			var admitted atomic.Int32
			var resumed atomic.Int32
			hostname := "control.example.test"
			if variant == "wrong_hostname" {
				hostname = "another.example.test"
			}
			certificate := visitorfixture.Certificate(t, hostname)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				admitted.Add(1)
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
					r.TLS.CurveID != tls.X25519MLKEM768 {
					t.Error("request reached HTTP without fresh hybrid TLS")
				}
				if r.TLS != nil && r.TLS.DidResume {
					resumed.Add(1)
				}
				if r.Header.Get("Authorization") != "Bearer fixture-access" ||
					r.Header.Get("Cookie") != "fixture=private" {
					t.Error("verified HTTP request lost its credentials")
				}
				payload, err := io.ReadAll(r.Body)
				if err != nil || string(payload) != "private request body" {
					t.Error("verified HTTP request lost its body")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.EnableHTTP2 = true
			server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			if variant == "classical" {
				server.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			if variant == "tls12" {
				server.TLS.MaxVersion = tls.VersionTLS12
			}
			server.StartTLS()
			defer server.Close()
			roots := visitorfixture.Roots(t, certificate)
			if variant == "untrusted" {
				roots = visitorfixture.Roots(t, visitorfixture.Certificate(t, hostname))
			}
			cache := tls.NewLRUClientSessionCache(2)
			original := &http.Transport{
				Proxy: nil, ForceAttemptHTTP2: true, DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{RootCAs: roots, ClientSessionCache: cache},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
				},
			}
			original.RegisterProtocol("https", httpRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("a registered alternative protocol bypassed native TLS")
				return nil, nil
			}))
			client, err := httpclient.PostQuantum(&http.Client{Transport: original, Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			for range 2 {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
					"https://control.example.test/operation", strings.NewReader("private request body"))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Authorization", "Bearer fixture-access")
				request.Header.Set("Cookie", "fixture=private")
				response, err := client.Do(request)
				if response != nil {
					_ = response.Body.Close()
				}
				if (err == nil) != (variant == "hybrid") {
					t.Fatalf("request outcome: %v", err)
				}
			}
			want := int32(0)
			if variant == "hybrid" {
				want = 2
			}
			if admitted.Load() != want {
				t.Fatalf("credential-bearing requests admitted=%d, want %d", admitted.Load(), want)
			}
			if variant == "hybrid" && resumed.Load() != 1 {
				t.Fatal("HTTP reconnect did not preserve caller-owned session resumption")
			}
			if original.TLSClientConfig.ClientSessionCache != cache ||
				original.TLSClientConfig.SessionTicketsDisabled ||
				original.TLSClientConfig.MinVersion != 0 ||
				len(original.TLSClientConfig.CurvePreferences) != 0 {
				t.Fatal("caller-owned transport or TLS settings were mutated")
			}
		})
	}
}

func TestPostQuantumHTTPRejectsUnownedTLSAndOpaqueTransports(t *testing.T) {
	unused := func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("rejected TLS override was called")
		return nil, nil
	}
	for name, test := range map[string]struct {
		transport http.RoundTripper
		code      string
	}{
		"opaque": {httpRoundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("opaque transport was called")
			return nil, nil
		}), "native_transport_required"},
		"unverified": {&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, "certificate_verification_required"},
		"TLS dial":   {&http.Transport{DialTLSContext: unused}, "tls_dial_override_forbidden"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := httpclient.PostQuantum(&http.Client{Transport: test.transport})
			var rejected *httpclient.TransportError
			if !errors.As(err, &rejected) || rejected.Code != test.code {
				t.Fatalf("transport rejection: %v", err)
			}
		})
	}
}

type httpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f httpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPostQuantumHTTPPlaintextIsActuallyLoopback(t *testing.T) {
	var admitted atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		admitted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client, err := httpclient.PostQuantum(&http.Client{Transport: &http.Transport{Proxy: nil}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	response, err = client.Get("http://10.0.0.1/private")
	var rejected *httpclient.TransportError
	if response != nil || !errors.As(err, &rejected) || rejected.Code != "https_required" || admitted.Load() != 1 {
		t.Fatal("private network address became a plaintext exception", err)
	}
	local, remote := net.Pipe()
	defer remote.Close()
	client, err = httpclient.PostQuantum(&http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return local, nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	_, err = client.Get("http://localhost/")
	if !errors.As(err, &rejected) || rejected.Code != "remote_loopback_peer_forbidden" {
		t.Fatal("connected peer escaped the loopback exception", err)
	}
}

func TestPostQuantumHTTPProtectsProxyCredentials(t *testing.T) {
	for _, variant := range []string{"hybrid", "classical", "plaintext_remote"} {
		t.Run(variant, func(t *testing.T) {
			var admitted atomic.Int32
			certificate := visitorfixture.Certificate(t, "proxy.example.test")
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				admitted.Add(1)
				if variant != "hybrid" || r.Method != http.MethodConnect ||
					r.Header.Get("Proxy-Authorization") == "" || r.TLS == nil ||
					r.TLS.CurveID != tls.X25519MLKEM768 {
					t.Error("proxy credentials reached an unverified connection")
				}
				w.WriteHeader(http.StatusBadGateway)
			}))
			proxy.Config.ErrorLog = log.New(io.Discard, "", 0)
			proxy.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			if variant == "classical" {
				proxy.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			proxy.StartTLS()
			defer proxy.Close()
			address, _ := url.Parse("https://proxy.example.test:443")
			if variant == "plaintext_remote" {
				address.Scheme = "http"
			}
			address.User = url.UserPassword("fixture", "private-proxy-password")
			client, err := httpclient.Control(&http.Client{
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(address),
					TLSClientConfig: &tls.Config{RootCAs: visitorfixture.Roots(t, certificate)},
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, proxy.Listener.Addr().String())
					},
				},
				Timeout: 3 * time.Second,
			}, "https://control.example.test")
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://control.example.test/operation", nil)
			if _, err := client.Do(request); err == nil {
				t.Fatal("fixture proxy unexpectedly forwarded the request")
			}
			want := int32(0)
			if variant == "hybrid" {
				want = 1
			}
			if admitted.Load() != want {
				t.Fatalf("proxy admitted=%d, want %d", admitted.Load(), want)
			}
		})
	}
}

func TestPostQuantumHTTPMiddlewarePreservesClientAndPoolOwnership(t *testing.T) {
	source := &http.Client{Timeout: time.Second}
	var calls atomic.Int32
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer owned-middleware" {
			t.Error("middleware lost authorization")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.Start()
	defer server.Close()
	client, err := httpclient.WithMiddleware(source, func(next http.RoundTripper) http.RoundTripper {
		return httpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			r = r.Clone(r.Context())
			r.Header.Set("Authorization", "Bearer owned-middleware")
			return next.RoundTrip(r)
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client, err = httpclient.PostQuantum(client)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	client.CloseIdleConnections()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("middleware lost its configured connection-pool cleanup")
	}
	if calls.Load() != 1 || client.Timeout != source.Timeout || source.Transport != nil || source.CheckRedirect != nil {
		t.Fatal("middleware or caller ownership changed")
	}
}

func TestPostQuantumHTTPKeepsLoopbackProxyCompatibility(t *testing.T) {
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			var dials atomic.Int32
			stopped := errors.New("fixture stops before any proxy handshake")
			proxy, _ := url.Parse(scheme + "://fixture:private@localhost:18888")
			client, err := httpclient.PostQuantum(&http.Client{Transport: &http.Transport{
				Proxy: http.ProxyURL(proxy),
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, stopped
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			_, err = client.Get("https://control.example.test/operation")
			if !errors.Is(err, stopped) || dials.Load() != 1 {
				t.Fatal("loopback proxy was rejected or bypassed its configured dialer", err)
			}
		})
	}
}
