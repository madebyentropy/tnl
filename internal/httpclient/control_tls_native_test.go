//go:build !js

package httpclient_test

import (
	"context"
	"crypto/tls"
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

func TestControlTLSExceptionKeepsVerificationAndHybridPreference(t *testing.T) {
	for _, variant := range []string{"hybrid", "classical", "tls12", "wrong_hostname", "untrusted"} {
		t.Run(variant, func(t *testing.T) {
			var admitted, resumed atomic.Int32
			hostname := "example.com"
			if variant == "wrong_hostname" {
				hostname = "another.example.test"
			}
			certificate := visitorfixture.Certificate(t, hostname)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				admitted.Add(1)
				group := tls.X25519MLKEM768
				if variant == "classical" {
					group = tls.X25519
				}
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != group {
					t.Error("control exception lost its key-agreement policy")
				}
				if r.ProtoMajor != 2 {
					t.Error("control exception lost the caller's HTTP/2 setting")
				}
				if r.TLS != nil && r.TLS.DidResume {
					resumed.Add(1)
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
			cache := tls.NewLRUClientSessionCache(1)
			original := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{
				ServerName: "example.com", ClientSessionCache: cache,
			}}
			if variant != "untrusted" {
				original.TLSClientConfig.RootCAs = visitorfixture.Roots(t, certificate)
			}
			client, err := httpclient.Control(&http.Client{Transport: original, Timeout: time.Second}, server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
			for range 2 {
				request, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, nil)
				response, err := client.Do(request)
				success := variant == "hybrid" || variant == "classical"
				if (err == nil) != success {
					t.Fatalf("control exception success=%v, want %v: %v", err == nil, success, err)
				}
				if response != nil {
					_ = response.Body.Close()
				}
			}
			want := int32(0)
			if variant == "hybrid" || variant == "classical" {
				want = 2
				if resumed.Load() != 1 {
					t.Fatal("control exception lost normal TLS 1.3 resumption")
				}
			}
			if admitted.Load() != want {
				t.Fatalf("admitted requests=%d, want %d", admitted.Load(), want)
			}
			if original.TLSClientConfig.MinVersion != 0 || original.TLSClientConfig.MaxVersion != 0 ||
				len(original.TLSClientConfig.CurvePreferences) != 0 || original.TLSClientConfig.ClientSessionCache != cache {
				t.Fatal("control exception mutated caller-owned TLS settings")
			}
		})
	}
}

func TestControlTLSClosesBothPoolsThroughMiddleware(t *testing.T) {
	closed := make(chan struct{}, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.StartTLS()
	defer server.Close()
	client, err := httpclient.Control(server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err = httpclient.WithMiddleware(client, func(next http.RoundTripper) http.RoundTripper { return next })
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, allow := range []bool{false, true} {
		ctx := httpclient.WithClassicalControlTLS(t.Context(), allow)
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	}
	client.CloseIdleConnections()
	for range 2 {
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("control middleware lost a connection pool's cleanup")
		}
	}
}

func TestControlTLSExceptionKeepsHTTPSProxyHybridThroughCONNECT(t *testing.T) {
	certificate := visitorfixture.Certificate(t, "*.example.test")
	var proxyRequests, targetRequests atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetRequests.Add(1)
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519 ||
			r.Header.Get("Authorization") != "Bearer fixture-control" {
			t.Error("classical control request lost TLS verification or its credential")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	target.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, CurvePreferences: []tls.CurveID{tls.X25519}}
	target.StartTLS()
	defer target.Close()
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyRequests.Add(1)
		if r.Method != http.MethodConnect || r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 ||
			r.Header.Get("Proxy-Authorization") == "" {
			t.Error("proxy exception weakened HTTPS proxy credentials")
		}
		upstream, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer upstream.Close()
		downstream, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer downstream.Close()
		if _, err := io.WriteString(downstream, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, downstream)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(downstream, upstream)
		_ = downstream.Close()
		<-done
	}))
	proxy.Config.ErrorLog = log.New(io.Discard, "", 0)
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	proxy.StartTLS()
	defer proxy.Close()
	address, _ := url.Parse("https://fixture:private-proxy@proxy.example.test:443")
	client, err := httpclient.Control(&http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(address), DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: visitorfixture.Roots(t, certificate)},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, proxy.Listener.Addr().String())
		},
	}, Timeout: 3 * time.Second}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://control.example.test/operation", strings.NewReader("private-control-body"))
	request.Header.Set("Authorization", "Bearer fixture-control")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if proxyRequests.Load() != 1 || targetRequests.Load() != 1 {
		t.Fatal("proxy or control request was skipped or repeated")
	}
}

func TestControlTLSExceptionCannotLeakIntoStrictPoolsOrOtherOrigins(t *testing.T) {
	var admitted atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		admitted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	server.StartTLS()
	defer server.Close()
	client, err := httpclient.Control(server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err = httpclient.WithMiddleware(client, func(next http.RoundTripper) http.RoundTripper {
		return next
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	allowed := httpclient.WithClassicalControlTLS(t.Context(), true)
	for _, allow := range []bool{false, true, false, true} {
		ctx := httpclient.WithClassicalControlTLS(allowed, allow)
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		response, err := client.Do(request)
		if (err == nil) != allow {
			t.Fatalf("allow=%v, request error=%v", allow, err)
		}
		if response != nil {
			_ = response.Body.Close()
		}
	}
	strict, err := httpclient.PostQuantum(client)
	if err != nil {
		t.Fatal(err)
	}
	defer strict.CloseIdleConnections()
	other, err := httpclient.Control(server.Client(), "https://another.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer other.CloseIdleConnections()
	for _, guarded := range []*http.Client{strict, other} {
		request, _ := http.NewRequestWithContext(allowed, http.MethodGet, server.URL, nil)
		if response, err := guarded.Do(request); err == nil {
			_ = response.Body.Close()
			t.Fatal("public-control exception escaped its origin or strict owner")
		}
	}
	if admitted.Load() != 2 {
		t.Fatalf("admitted requests=%d, want 2", admitted.Load())
	}
}
