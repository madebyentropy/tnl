package tlspolicy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestRequirePostQuantumClonesDynamicConfigurations(t *testing.T) {
	testKeyAgreementClonesDynamicConfigurations(t, false)
}

func TestAllowClassicalTLSClonesDynamicConfigurations(t *testing.T) {
	testKeyAgreementClonesDynamicConfigurations(t, true)
}

func TestDatabaseKeyAgreementPreservesOwnedConfigAndSessionSettings(t *testing.T) {
	for name, configure := range map[string]func(*tls.Config){
		"strict": ConfigurePostQuantum, "classical": ConfigureAllowClassicalTLS,
	} {
		t.Run(name, func(t *testing.T) {
			cache := tls.NewLRUClientSessionCache(1)
			sentinel := errors.New("caller session hook")
			for _, disabled := range []bool{false, true} {
				config := &tls.Config{
					SessionTicketsDisabled: disabled, ClientSessionCache: cache,
					WrapSession:   func(tls.ConnectionState, *tls.SessionState) ([]byte, error) { return nil, sentinel },
					UnwrapSession: func([]byte, tls.ConnectionState) (*tls.SessionState, error) { return nil, sentinel },
				}
				configure(config)
				if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 ||
					config.SessionTicketsDisabled != disabled || config.ClientSessionCache != cache {
					t.Fatal("in-place policy lost caller-owned session settings")
				}
				if _, err := config.WrapSession(tls.ConnectionState{}, nil); err != sentinel {
					t.Fatal("in-place policy replaced the ticket issuer")
				}
				if _, err := config.UnwrapSession(nil, tls.ConnectionState{}); err != sentinel {
					t.Fatal("in-place policy replaced the ticket verifier")
				}
				want := []tls.CurveID{tls.X25519MLKEM768}
				if name == "classical" {
					want = append(want, tls.X25519, tls.CurveP256, tls.CurveP384)
				}
				if !slices.Equal(config.CurvePreferences, want) {
					t.Fatal("in-place policy changed the required groups")
				}
			}
		})
	}
}

func testKeyAgreementClonesDynamicConfigurations(t *testing.T, allowClassical bool) {
	t.Helper()
	ticketErr := errors.New("caller-owned session hook")
	selected := &tls.Config{
		MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519},
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
		WrapSession: func(tls.ConnectionState, *tls.SessionState) ([]byte, error) {
			return nil, ticketErr
		},
		UnwrapSession: func([]byte, tls.ConnectionState) (*tls.SessionState, error) {
			return nil, ticketErr
		},
	}
	base := selected.Clone()
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, nil }
	strict := RequirePostQuantum(base)
	wantCurves := []tls.CurveID{tls.X25519MLKEM768}
	if allowClassical {
		strict = AllowClassicalTLS(base)
		wantCurves = append(wantCurves, tls.X25519, tls.CurveP256, tls.CurveP384)
	}
	for _, original := range []*tls.Config{base, selected} {
		if original.MinVersion != tls.VersionTLS12 || !slices.Equal(original.CurvePreferences, []tls.CurveID{tls.X25519}) {
			t.Fatal("policy mutated caller configuration")
		}
	}
	dynamic, err := strict.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []*tls.Config{strict, dynamic} {
		if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 ||
			config.SessionTicketsDisabled || config.ClientSessionCache != selected.ClientSessionCache ||
			config.WrapSession == nil || config.UnwrapSession == nil ||
			!slices.Equal(config.CurvePreferences, wantCurves) {
			t.Fatal("dynamic configuration lost key agreement or caller session settings")
		}
		if _, err := config.WrapSession(tls.ConnectionState{}, nil); !errors.Is(err, ticketErr) {
			t.Fatal("ticket issuer was replaced", err)
		}
		if _, err := config.UnwrapSession(nil, tls.ConnectionState{}); !errors.Is(err, ticketErr) {
			t.Fatal("ticket verifier was replaced", err)
		}
	}
	dynamic.CurvePreferences[0] = tls.X25519
	if strict.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("configurations share mutable curve preferences")
	}
}

func TestRequirePostQuantumDynamicSelectionResults(t *testing.T) {
	selectionErr := errors.New("certificate selection failed")
	for _, result := range []error{nil, selectionErr} {
		config := RequirePostQuantum(&tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, result },
		})
		selected, err := config.GetConfigForClient(&tls.ClientHelloInfo{})
		if selected != nil || !errors.Is(err, result) {
			t.Fatalf("selection result = %v, %v; want nil, %v", selected, err, result)
		}
	}
	if RequirePostQuantum(nil).MinVersion != tls.VersionTLS13 {
		t.Fatal("nil configuration lost strict defaults")
	}
}

func TestRequirePostQuantumResumptionStillRequiresHybrid(t *testing.T) {
	// a classical session ticket must not bypass the new handshake's group policy.
	// resumption is allowed, but its fresh key exchange must be hybrid.
	var ticketKey [32]byte
	ticketKey[0] = 1
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, "ok"); err != nil {
			t.Error(err)
		}
	})
	legacy := httptest.NewUnstartedServer(handler)
	legacy.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	legacy.TLS.SetSessionTicketKeys([][32]byte{ticketKey})
	legacy.StartTLS()
	defer legacy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(legacy.Certificate())
	trust := &tls.Config{
		RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13,
		ClientSessionCache: tls.NewLRUClientSessionCache(1), CurvePreferences: []tls.CurveID{tls.X25519},
	}
	get := func(server *httptest.Server, config *tls.Config) (tls.ConnectionState, error) {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		response, err := client.Get(server.URL)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer response.Body.Close()
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		return *response.TLS, nil
	}
	state, err := get(legacy, trust)
	if err != nil || state.DidResume {
		t.Fatal("initial classical handshake failed", state, err)
	}
	state, err = get(legacy, trust)
	if err != nil || !state.DidResume || state.CurveID != tls.X25519 {
		t.Fatal("fixture did not establish a resumable classical session")
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = RequirePostQuantum(legacy.TLS)
	server.StartTLS()
	defer server.Close()
	classicalOnly := trust.Clone()
	classicalOnly.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	ticket, ok := trust.ClientSessionCache.Get(trust.ServerName)
	if !ok {
		t.Fatal("fixture did not retain its classical ticket")
	}
	classicalOnly.ClientSessionCache.Put(trust.ServerName, ticket)
	if _, err := get(server, classicalOnly); err == nil {
		t.Fatal("a cached classical session bypassed the strict server's key exchange")
	}
	trust.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	for range 2 {
		state, err := get(server, trust)
		if err != nil || !state.DidResume || state.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("strict server lost hybrid resumption: state=%+v err=%v", state, err)
		}
	}
	for range 2 {
		state, err := get(legacy, RequirePostQuantum(trust))
		if err != nil || !state.DidResume || state.CurveID != tls.X25519MLKEM768 {
			t.Fatal("strict client lost hybrid resumption", state, err)
		}
	}
	// a caller may still disable resumption. the policy must not turn it on.
	disabled := RequirePostQuantum(&tls.Config{SessionTicketsDisabled: true})
	if !disabled.SessionTicketsDisabled || disabled.ClientSessionCache != nil {
		t.Fatal("policy changed the caller's explicit session settings")
	}
}

func TestRequirePostQuantumTLSHandshake(t *testing.T) {
	testKeyAgreementTLSHandshake(t, false)
}

func TestAllowClassicalTLSHandshake(t *testing.T) {
	testKeyAgreementTLSHandshake(t, true)
}

func testKeyAgreementTLSHandshake(t *testing.T, allowClassical bool) {
	t.Helper()
	// explicit requirements must not depend on process-wide default switches.
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssecpmlkem=0")
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()
	for _, test := range []struct {
		name     string
		group    tls.CurveID
		version  uint16
		accepted bool
	}{
		{"hybrid", tls.X25519MLKEM768, tls.VersionTLS13, true},
		{"classical", tls.X25519, tls.VersionTLS13, allowClassical},
		{"tls12", tls.X25519, tls.VersionTLS12, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			base := &tls.Config{Certificates: []tls.Certificate{certificate}}
			// a certificate-selection callback must not relax the requirement.
			base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return &tls.Config{Certificates: []tls.Certificate{certificate}}, nil
			}
			serverTLS := RequirePostQuantum(base)
			if allowClassical {
				serverTLS = AllowClassicalTLS(base)
			}
			listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				done <- conn.(*tls.Conn).HandshakeContext(ctx)
			}()
			conn, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
				RootCAs: roots, ServerName: "127.0.0.1", MinVersion: test.version, MaxVersion: test.version,
				CurvePreferences: []tls.CurveID{test.group},
			}}).DialContext(ctx, "tcp", listener.Addr().String())
			if conn != nil {
				defer conn.Close()
				state := conn.(*tls.Conn).ConnectionState()
				if state.CurveID != test.group || state.DidResume {
					t.Errorf("negotiated %s", state.CurveID)
				}
			}
			serverErr := <-done
			if (err == nil) != test.accepted || (serverErr == nil) != test.accepted {
				t.Fatalf("accepted=%t, client=%v, server=%v", test.accepted, err, serverErr)
			}
		})
	}
}
