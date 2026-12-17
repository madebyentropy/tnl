package transporttest

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/testutils/simnet"
)

// Packets gives one test its own UDP network. create all endpoints inside
// synctest.Test so packet delivery and transport timers share the same clock.
func Packets(t testing.TB, count int) []net.PacketConn {
	t.Helper()
	network := &simnet.Simnet{Router: &packetRouter{}}
	packets := make([]net.PacketConn, count)
	for i := range packets {
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 10000 + i}
		packets[i] = network.NewEndpoint(addr, simnet.NodeBiDiLinkSettings{
			Latency:  time.Millisecond,
			Uplink:   simnet.LinkSettings{MTU: 65535},
			Downlink: simnet.LinkSettings{MTU: 65535},
		})
	}
	if err := network.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, conn := range packets {
			_ = conn.Close()
		}
		if err := network.Close(); err != nil {
			t.Error(err)
		}
	})
	return packets
}

type packetDialer struct{ *quic.Transport }

func PacketDialer(t testing.TB, packet net.PacketConn) muxsession.QUICDialer {
	t.Helper()
	transport := &quic.Transport{Conn: packet}
	t.Cleanup(func() { _ = transport.Close() })
	return packetDialer{transport}
}

func (d packetDialer) DialQUIC(ctx context.Context, remote net.Addr, trust *tls.Config, config *quic.Config) (*quic.Conn, error) {
	return d.Dial(ctx, remote, trust, config)
}

type packetRouter struct{ simnet.PerfectRouter }

func (r *packetRouter) SendPacket(p simnet.Packet) error {
	// simnet keys addresses by raw bytes; ICE also sends IPv4-mapped addresses.
	if addr, ok := p.To.(*net.UDPAddr); ok && addr.IP.To4() != nil {
		p.To = &net.UDPAddr{IP: addr.IP.To4(), Port: addr.Port}
	}
	return r.PerfectRouter.SendPacket(p)
}
