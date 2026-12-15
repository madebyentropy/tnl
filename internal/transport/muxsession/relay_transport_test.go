package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

func TestRelayTransportRejectsV1BeforeOpeningStreams(t *testing.T) {
	serverTLS, roots := testTLSConfigs(t)
	listener, err := listenQUICWithALPN("127.0.0.1:0", serverTLS, QUICConfig{}, "tnl-tunnel/1")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := (OwnedQUICConnector{TLSConfig: roots}).Connect(ctx, Endpoint{Address: listener.Addr().String(), ServerName: "relay.test"})
	if s != nil || !errors.Is(err, ErrIncompatibleTunnel) {
		t.Fatal("v1 management session was not rejected at setup", err)
	}
}

func TestRelayTransportRejectsRetiredALPNAndWrongHostname(t *testing.T) {
	for _, name := range []string{"quic", "wss"} {
		tcp := name == "wss"
		for _, variant := range []string{"current", "classical only", "tls12", "retired alpn", "unknown alpn", "wrong hostname", "untrusted certificate"} {
			t.Run(name+"/"+variant, func(t *testing.T) {
				serverTLS, roots := testTLSConfigs(t)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				var address string
				var accept func() (Session, error)
				var closeListener func() error
				if tcp {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					address, closeListener = listener.Addr().String(), listener.Close
					accept = func() (Session, error) {
						conn, err := listener.Accept()
						if err != nil {
							return nil, err
						}
						return AcceptWebSocket(ctx, conn, serverTLS, WebSocketConfig{})
					}
				} else {
					listener, err := ListenQUIC("127.0.0.1:0", serverTLS, QUICConfig{})
					if err != nil {
						t.Fatal(err)
					}
					address, closeListener = listener.Addr().String(), listener.Close
					accept = func() (Session, error) { return listener.Accept(ctx) }
				}
				done := make(chan error, 1)
				go func() {
					session, err := accept()
					if session != nil {
						defer session.Close()
						state := session.(AcceptedPeer).TLSConnectionState()
						if state.CurveID != tls.X25519MLKEM768 {
							t.Error("relay lost hybrid post-quantum key agreement")
						}
						wantALPN := ALPN
						if tcp {
							wantALPN = "http/1.1"
						}
						if state.NegotiatedProtocol != wantALPN || state.ServerName != "relay.test" {
							t.Error("relay lost verified transport identity")
						}
					}
					done <- err
				}()
				t.Cleanup(func() { cancel(); _ = closeListener(); <-done })
				client := roots.Clone()
				client.ServerName, client.NextProtos = "relay.test", []string{ALPN}
				if tcp {
					client.NextProtos = []string{"http/1.1"}
				}
				switch variant {
				case "classical only":
					client.CurvePreferences = []tls.CurveID{tls.X25519}
				case "tls12":
					client.MaxVersion = tls.VersionTLS12
				case "retired alpn":
					client.NextProtos = []string{"tnl-connector/1"}
				case "unknown alpn":
					client.NextProtos = []string{"unrecognized/1"}
				case "wrong hostname":
					client.ServerName = "another.relay.test"
				case "untrusted certificate":
					_, client = testTLSConfigs(t)
					client.ServerName, client.NextProtos = "relay.test", []string{ALPN}
					if tcp {
						client.NextProtos = []string{"http/1.1"}
					}
				}
				var err error
				if tcp {
					connection, problem := (&tls.Dialer{Config: client}).DialContext(ctx, "tcp", address)
					err = problem
					if connection != nil {
						_ = connection.Close()
					}
				} else {
					remote, problem := net.ResolveUDPAddr("udp", address)
					if problem != nil {
						t.Fatal(problem)
					}
					connection, problem := testQUICTransport(t).DialQUIC(ctx, remote, client, nil)
					err = problem
					if connection != nil {
						_ = connection.CloseWithError(0, "")
					}
				}
				if (err == nil) != (variant == "current") {
					t.Fatalf("transport boundary: %v", err)
				}
			})
		}
	}
}
