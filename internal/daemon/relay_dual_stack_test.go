package daemon

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func TestRelayDualStackTransports(t *testing.T) {
	ca := newTestCertificateAuthority(t)
	trust := serviceRuntimeTLS(t, ca, "relay.integration.test", "process.relay.integration.test")
	roots := &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tcp, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := listenRelayQUIC(tcp.Addr().String(), nil, trust, muxsession.QUICConfig{}, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	accepted := make(chan muxsession.Session, 4)
	keep := func(ctx context.Context, session muxsession.Session) error {
		select {
		case accepted <- session:
		case <-ctx.Done():
			return session.Close()
		}
		<-ctx.Done()
		return session.Close()
	}
	done := make(chan error, 2)
	go func() {
		done <- serveWebSocketSessions(ctx, tcp, trust, muxsession.WebSocketConfig{},
			func(ctx, _ context.Context, session muxsession.Session, authenticated func()) error {
				authenticated()
				return keep(ctx, session)
			})
	}()
	go func() { done <- serveQUICSessions(ctx, udp, keep) }()
	defer func() {
		cancel()
		_ = tcp.Close()
		_ = udp.Close()
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()
	_, port, err := net.SplitHostPort(tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// keep all four sessions open together on the same public TCP/UDP port.
	owner := t
	for _, ip := range []string{"127.0.0.1", "::1"} {
		for _, transport := range []string{"wss", "quic"} {
			t.Run(ip+"/"+transport, func(t *testing.T) {
				var connector muxsession.Connector = muxsession.WebSocketConnector{TLSConfig: roots}
				if transport == "quic" {
					connector = muxsession.OwnedQUICConnector{TLSConfig: roots}
				}
				client, err := connector.Connect(ctx, muxsession.Endpoint{
					Address: net.JoinHostPort(ip, port), ServerName: "relay.integration.test",
				})
				if err != nil {
					t.Fatal(err)
				}
				owner.Cleanup(func() { _ = client.Close() })
				var server muxsession.Session
				select {
				case server = <-accepted:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				peer, ok := server.(muxsession.AcceptedPeer)
				if !ok {
					t.Fatal("relay transport lost its accepted network identity")
				}
				if transport == "quic" {
					bound, ok := server.(muxsession.IPBoundPeer)
					if !ok || !bound.RemoteIPBound() {
						t.Fatal("relay QUIC transport lost its source-IP fence")
					}
				}
				host, _, err := net.SplitHostPort(peer.RemoteAddr().String())
				if err != nil || !net.ParseIP(host).Equal(net.ParseIP(ip)) {
					t.Fatal("relay observed the wrong address family", peer.RemoteAddr(), err)
				}
				stream, err := client.OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Close()
				_ = stream.SetDeadline(time.Now().Add(time.Second))
				const message = "dual-stack relay bytes"
				if _, err := io.WriteString(stream, message); err != nil {
					t.Fatal(err)
				}
				remote, err := server.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer remote.Close()
				_ = remote.SetDeadline(time.Now().Add(time.Second))
				buffer := make([]byte, len(message))
				if _, err := io.ReadFull(remote, buffer); err != nil || string(buffer) != message {
					t.Fatal("relay stream changed application bytes", string(buffer), err)
				}
				if _, err := remote.Write(buffer); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(stream, buffer); err != nil || string(buffer) != message {
					t.Fatal("relay response changed application bytes", string(buffer), err)
				}
			})
		}
	}
}
