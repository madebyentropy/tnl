package peer

import (
	"context"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPeerObservationNegotiationKeepsOriginalProtocolFallback(t *testing.T) {
	for _, capable := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
		t.Run(map[bool]string{false: "old", true: "new"}[capable[0]]+"/"+map[bool]string{false: "old", true: "new"}[capable[1]], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := newSessionPacketPair(t, ctx)
			for side, enabled := range capable {
				if enabled {
					p.transports[side].EnableConnectorObservations()
				}
			}
			serverTLS, trust := peerTLS(t)
			config, err := (muxsession.QUICResources{Streams: 2, ControlStreams: 2, ReceiveBytes: 1 << 20}).QUICConfig()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := p.transports[1].Listen(serverTLS, config)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, connection, err := p.transports[0].Dial(ctx, trust, config)
			if err != nil {
				t.Fatal(err)
			}
			p.sessions[0] = client
			server, _, err := listener.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			p.sessions[1] = server
			want := muxsession.ALPN
			if capable[0] && capable[1] {
				want = tunnelv1.ConnectorObservationALPN
			}
			if got := connection.ConnectionState().TLS.NegotiatedProtocol; got != want {
				t.Fatalf("protocol = %q, want %q", got, want)
			}
		})
	}
}
