//go:build !js

package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
)

type webSocketDeadlineRecorder struct {
	net.Conn
	read, write time.Time
	err         error
}

func (c *webSocketDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	c.read = deadline
	return c.err
}

func (c *webSocketDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	c.write = deadline
	return c.err
}

func TestWebSocketNetworkWriteDeadlineUsesResettableSocket(t *testing.T) {
	adapter, socket := &webSocketDeadlineRecorder{}, &webSocketDeadlineRecorder{}
	network := &webSocketNetwork{Conn: adapter, peer: socket}
	for _, deadline := range []time.Time{time.Now().Add(-time.Second), time.Now().Add(time.Second), {}} {
		if err := network.SetWriteDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if socket.write != deadline || !adapter.write.IsZero() {
			t.Fatal("yamux armed the websocket adapter's permanent write-context timer")
		}
		if err := network.SetDeadline(deadline); err != nil || adapter.read != deadline || socket.write != deadline || !adapter.write.IsZero() {
			t.Fatal("combined deadline lost the independent read and socket-write limits", err)
		}
	}
	socket.err = errors.New("socket deadline failed")
	if err := network.SetWriteDeadline(time.Now()); !errors.Is(err, socket.err) {
		t.Fatal("socket deadline failure was hidden", err)
	}
}

func TestWebSocketNativeTrustIsRequired(t *testing.T) {
	for _, trust := range []*tls.Config{nil, {InsecureSkipVerify: true}} {
		session, err := (WebSocketConnector{TLSConfig: trust}).Connect(t.Context(), Endpoint{
			Address: "relay.test:443", ServerName: "relay.test",
		})
		var problem *WebSocketError
		if session != nil || !errors.As(err, &problem) || problem.Code != "trust_required" {
			t.Fatal("native connector bypassed transport trust", session, err)
		}
	}
}

func TestWebSocketServerRequiresHybridAndClonesDynamicConfig(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	selected := base.Clone()
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, nil }
	wss, err := webSocketServerTLSConfig(base, false)
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := wss.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []*tls.Config{wss, dynamic} {
		if config.MinVersion != tls.VersionTLS13 ||
			!slices.Equal(config.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) ||
			config.SessionTicketsDisabled || config.ClientSessionCache != nil ||
			!slices.Equal(config.NextProtos, []string{"http/1.1"}) {
			t.Fatal("WSS lost strict hybrid policy or ALPN", config)
		}
	}
	for _, config := range []*tls.Config{base, selected} {
		if config.MinVersion != tls.VersionTLS12 || !slices.Equal(config.CurvePreferences, []tls.CurveID{tls.CurveP256}) {
			t.Fatal("WSS mutated caller trust")
		}
	}
	for _, server := range []bool{false, true} {
		strict, err := transportTLSConfigForALPN(base, "relay.test", server, ALPN)
		if err != nil {
			t.Fatal(err)
		}
		dynamic, err := strict.GetConfigForClient(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		for _, config := range []*tls.Config{strict, dynamic} {
			if config.MinVersion != tls.VersionTLS13 || !slices.Equal(config.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
				t.Fatal("native transport lost strict hybrid policy", config)
			}
		}
	}
}

func TestWebSocketNativeClientStillRequiresHybridTLS(t *testing.T) {
	serverTLS, roots := testTLSConfigs(t)
	serverTLS.MinVersion = tls.VersionTLS13
	serverTLS.CurvePreferences = []tls.CurveID{tls.X25519}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer connection.Close()
		done <- connection.(*tls.Conn).HandshakeContext(ctx)
	}()
	session, err := (WebSocketConnector{TLSConfig: roots, Config: WebSocketConfig{DisableProxy: true, AllowClassicalTLS: true}}).Connect(ctx, Endpoint{
		Address: listener.Addr().String(), ServerName: "relay.test",
	})
	if session != nil {
		_ = session.Close()
	}
	serverErr := <-done
	if err == nil || serverErr == nil {
		t.Fatal("native WSS client downgraded to classical key agreement", err)
	}
}

func TestWebSocketCompatibilityTLSIsVerifiedResumableAndHybridPreferred(t *testing.T) {
	serverTLS, trust := testTLSConfigs(t)
	selected := serverTLS.Clone()
	serverTLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, nil }
	config, err := webSocketServerTLSConfig(serverTLS, true)
	if err != nil {
		t.Fatal(err)
	}
	dynamic, err := config.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []*tls.Config{config, dynamic} {
		if candidate.MinVersion != tls.VersionTLS13 || candidate.MaxVersion != tls.VersionTLS13 ||
			candidate.SessionTicketsDisabled || candidate.ClientSessionCache != nil ||
			candidate.WrapSession != nil || candidate.UnwrapSession != nil ||
			!slices.Equal(candidate.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}) ||
			!slices.Equal(candidate.NextProtos, []string{"http/1.1"}) {
			t.Fatal("WSS exception relaxed more than key agreement", candidate)
		}
	}
	for _, original := range []*tls.Config{serverTLS, selected} {
		if original.SessionTicketsDisabled || len(original.CurvePreferences) != 0 {
			t.Fatal("WSS exception changed the certificate owner's configuration")
		}
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	for _, variant := range []string{"hybrid_preferred", "classical", "tls12", "wrong_hostname", "untrusted_certificate"} {
		t.Run(variant, func(t *testing.T) {
			clientTLS := trust.Clone()
			clientTLS.ServerName = "relay.test"
			clientTLS.CurvePreferences = []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
			clientTLS.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			switch variant {
			case "classical":
				clientTLS.CurvePreferences = []tls.CurveID{tls.X25519}
			case "tls12":
				clientTLS.MaxVersion = tls.VersionTLS12
			case "wrong_hostname":
				clientTLS.ServerName = "another.relay.test"
			case "untrusted_certificate":
				_, otherTrust := testTLSConfigs(t)
				clientTLS.RootCAs = otherTrust.RootCAs
			}
			transport := &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			for attempt := range 2 {
				response, err := client.Get(server.URL)
				accepted := variant == "hybrid_preferred" || variant == "classical"
				if (err == nil) != accepted {
					t.Fatal("WSS exception lost the expected trust boundary", err)
				}
				if err != nil {
					continue
				}
				_, readErr := io.Copy(io.Discard, response.Body)
				closeErr := response.Body.Close()
				if err := errors.Join(readErr, closeErr); err != nil {
					t.Fatal(err)
				}
				want := tls.X25519MLKEM768
				if variant == "classical" {
					want = tls.X25519
				}
				if response.TLS == nil || response.TLS.Version != tls.VersionTLS13 ||
					response.TLS.CurveID != want || response.TLS.DidResume != (attempt > 0) {
					t.Fatal("WSS lost verified resumption or preferred key agreement", response.TLS)
				}
			}
		})
	}
	// the accepting listener's exception cannot mutate the shared strict policy.
	if strict := tlspolicy.RequirePostQuantum(serverTLS); !slices.Equal(strict.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Fatal("WSS exception escaped to another transport")
	}
}

func TestWebSocketNativePeerMetadataIsRequired(t *testing.T) {
	accepted := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- connection
	}))
	defer server.Close()
	client, _, err := websocket.Dial(t.Context(), server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	connection := <-accepted
	session, err := newWebSocketSession(t.Context(), connection, nil, false, 0)
	var problem *WebSocketError
	if session != nil || !errors.As(err, &problem) || problem.Code != "peer_required" {
		t.Fatal("native session invented socket metadata", session, err)
	}
}
