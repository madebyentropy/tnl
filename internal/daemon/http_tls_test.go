package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
)

func TestPrivateControlHTTPServerRequiresPostQuantumTLS(t *testing.T) {
	const hostname = "control.example.test"
	certificate := visitorfixture.Certificate(t, hostname)
	base := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	// certificate reloads must not restore permissive key agreement.
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{certificate}}, nil
	}
	var requests atomic.Int32
	server := privateControlHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 {
			t.Error("control accepted a connection without fresh hybrid keys")
		}
		w.WriteHeader(http.StatusNoContent)
	}), base)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serveTLS(server, listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	for _, variant := range []string{"hybrid", "classical", "tls12", "wrong hostname", "untrusted certificate"} {
		t.Run(variant, func(t *testing.T) {
			trust := &tls.Config{
				RootCAs: visitorfixture.Roots(t, certificate), ServerName: hostname,
				MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				ClientSessionCache: tls.NewLRUClientSessionCache(1),
			}
			switch variant {
			case "classical":
				trust.CurvePreferences = []tls.CurveID{tls.X25519}
			case "tls12":
				trust.MinVersion, trust.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			case "wrong hostname":
				trust.ServerName = "another.example.test"
			case "untrusted certificate":
				trust.RootCAs = x509.NewCertPool()
			}
			before := requests.Load()
			transport := &http.Transport{TLSClientConfig: trust, DisableKeepAlives: true}
			defer transport.CloseIdleConnections()
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+listener.Addr().String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer fixture-only")
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			response, err := client.Do(request)
			if response != nil {
				defer response.Body.Close()
			}
			if variant == "hybrid" {
				if err != nil || requests.Load() != before+1 {
					t.Fatalf("hybrid request failed: %v", err)
				}
				resumed, err := client.Do(request.Clone(t.Context()))
				if resumed != nil {
					defer resumed.Body.Close()
				}
				if err != nil || requests.Load() != before+2 || resumed.TLS == nil ||
					!resumed.TLS.DidResume || resumed.TLS.CurveID != tls.X25519MLKEM768 {
					t.Fatal("private control did not retain verified hybrid resumption", err)
				}
				return
			}
			if err == nil || requests.Load() != before {
				t.Fatal("unsupported peer reached the control handler")
			}
			if variant == "wrong hostname" {
				var invalid x509.HostnameError
				if !errors.As(err, &invalid) {
					t.Fatalf("hostname verification lost its cause: %v", err)
				}
			}
			if variant == "untrusted certificate" {
				var invalid x509.UnknownAuthorityError
				if !errors.As(err, &invalid) {
					t.Fatalf("certificate verification lost its cause: %v", err)
				}
			}
		})
	}
	if base.MinVersion != tls.VersionTLS12 || base.SessionTicketsDisabled {
		t.Fatal("server mutated caller TLS configuration")
	}
	if controlHTTPServer(http.NotFoundHandler(), nil).TLSConfig != nil {
		t.Fatal("loopback proxy backend unexpectedly enabled TLS")
	}
	if controlHTTPServer(http.NotFoundHandler(), base).TLSConfig != base {
		t.Fatal("shared HTTP mechanics changed the deployment proxy's TLS policy")
	}
}
