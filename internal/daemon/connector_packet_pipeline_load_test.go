//go:build darwin || linux

package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// keep these intermediate ceilings out of the physical delivery workload.
// every case retains the TCP legs, stream limits, verified bytes and half-closes.
func TestLoadConnectorPacketPipeline(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	checkConnectorStreamBytes(t)
	for _, path := range []string{"native", "native-tls", "virtual-udp", "memory", "memory-tls", "endpoint-memory", "endpoint-memory-tls"} {
		t.Run(path, func(t *testing.T) {
			target := startConnectorUDPStreamTargetAt(t, newRuntimeTopology(t), "127.0.0.1:0", false)
			var client, server muxsession.Session
			switch path {
			case "native", "native-tls":
				client, server = connectorQUICSessions(t)
			case "virtual-udp":
				var pair [2]net.PacketConn
				for i := range pair {
					socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = socket.Close() })
					// expose only the same scalar interface as a virtual endpoint.
					pair[i] = struct{ net.PacketConn }{socket}
				}
				client, server = pipelineQUIC(t, pair, pair[1].LocalAddr())
			default:
				pair := pipelineMemoryPair(t)
				if path == "endpoint-memory" || path == "endpoint-memory-tls" {
					left, right := pipelineEndpoint(t, pair[0], 0), pipelineEndpoint(t, pair[1], 1)
					client, server = pipelineQUIC(t, [2]net.PacketConn{left, right}, left.RemoteAddr())
				} else {
					client, server = pipelineQUIC(t, [2]net.PacketConn{pair[0], pair[1]}, pair[1].LocalAddr())
				}
			}
			address := connectorQUICBridge(t, target, client, server, path == "native-tls" || path == "memory-tls" || path == "endpoint-memory-tls")
			measureConnectorUDPStream(t, func() (net.Conn, error) {
				return net.DialTimeout("tcp", address, time.Second)
			}, 'b', connectorUDPWorkers, *connectorUDPStreamBytes)
		})
	}
}

type pipelineOpen func(context.Context) (net.Conn, error)

func pipelineVisitorTLS(t *testing.T, client, server muxsession.Session) (pipelineOpen, pipelineOpen) {
	const name = "visitor.test"
	ca := newTestCertificateAuthority(t)
	trust := tlspolicy.RequirePostQuantum(&tls.Config{RootCAs: ca.roots, ServerName: name, MinVersion: tls.VersionTLS13})
	serve := tlspolicy.RequirePostQuantum(serviceRuntimeTLS(t, ca, name))
	return func(ctx context.Context) (net.Conn, error) {
			stream, err := client.OpenStream(ctx)
			if err != nil {
				return nil, err
			}
			return tls.Client(stream, trust), nil
		}, func(ctx context.Context) (net.Conn, error) {
			stream, err := server.AcceptStream(ctx)
			if err != nil {
				return nil, err
			}
			return tls.Server(stream, serve), nil
		}
}

func pipelineQUIC(t *testing.T, pair [2]net.PacketConn, remote net.Addr) (muxsession.Session, muxsession.Session) {
	t.Helper()
	const name = "stream.test"
	ca := newTestCertificateAuthority(t)
	serve := tlspolicy.RequirePostQuantum(serviceRuntimeTLS(t, ca, name))
	trust := tlspolicy.RequirePostQuantum(&tls.Config{RootCAs: ca.roots, ServerName: name, MinVersion: tls.VersionTLS13})
	serve.NextProtos, trust.NextProtos = []string{muxsession.ALPN}, []string{muxsession.ALPN}
	left, right := &quic.Transport{Conn: pair[0]}, &quic.Transport{Conn: pair[1]}
	t.Cleanup(func() { _ = errors.Join(left.Close(), right.Close()) })
	listener, err := right.Listen(serve, tunnel.ConnectorQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := left.Dial(ctx, remote, trust, tunnel.ConnectorQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(conn *quic.Conn) muxsession.Session {
		session, err := muxsession.AdoptQUIC(conn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session
	}
	out := adopt(client)
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i, conn := range []*quic.Conn{client, server} {
			stats := conn.ConnectionStats()
			t.Logf("inner QUIC side=%d sent=%d received=%d lost=%d", i, stats.PacketsSent, stats.PacketsReceived, stats.PacketsLost)
		}
	})
	return out, adopt(server)
}

// this path exercises the actual endpoint, size proof, delivery authentication,
// scheduling and replay checks. there is no relay process or physical socket.
func pipelineEndpoint(t *testing.T, conn *pipelinePackets, role uint8) *peer.Endpoint {
	t.Helper()
	owner, err := peer.NewSharedDatagrams(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owner.Close(); err != nil {
			t.Error(err)
		}
	})
	carrier, err := owner.Register(peer.PairBinding{
		Delivery: tunnelv1.PeerDelivery{Pair: [16]byte{1}, Generation: 1},
		Key:      [32]byte{2}, Role: role, Path: peer.RelayA,
	})
	if err != nil {
		t.Fatal(err)
	}
	slot := peer.NewCarrierSlot()
	if err := slot.Install(carrier); err != nil {
		t.Fatal(err)
	}
	endpoint, err := peer.New(t.Context(), peer.Config{
		Role: role, Key: [32]byte{3}, Paths: [2]peer.Carrier{slot, peer.NewCarrierSlot()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := endpoint.Close(); err != nil {
			t.Error(err)
		}
	})
	return endpoint
}

// each send transfers a standalone packet, just like DatagramSession.
// bound both directions and drop on overflow rather than block a shared writer.
type pipelinePackets struct {
	local, remote *net.UDPAddr
	in, out       chan []byte
	closed        chan struct{}
	interrupt     chan struct{}
	drops         atomic.Uint64
	batched       atomic.Uint64
}

func pipelineMemoryPair(t *testing.T) [2]*pipelinePackets {
	var pair [2]*pipelinePackets
	for i := range pair {
		p := &pipelinePackets{
			local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000 + i},
			in:    make(chan []byte, 256), closed: make(chan struct{}), interrupt: make(chan struct{}, 1),
		}
		pair[i] = p
		t.Cleanup(func() {
			_ = p.Close()
			t.Logf("memory side=%d batched=%d drops=%d", i, p.batched.Load(), p.drops.Load())
		})
	}
	for i, p := range pair {
		p.remote, p.out = pair[1-i].local, pair[1-i].in
	}
	return pair
}

func (p *pipelinePackets) SupportsDatagrams() bool { return true }
func (p *pipelinePackets) LocalAddr() net.Addr     { return p.local }
func (p *pipelinePackets) Close() error            { close(p.closed); return nil }

func (p *pipelinePackets) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr != p.remote {
		return 0, net.ErrWriteToConnected
	}
	select {
	case p.out <- bytes.Clone(b):
	default:
		p.drops.Add(1)
	}
	return len(b), nil
}

func (p *pipelinePackets) SendDatagrams(ctx context.Context, packets [][]byte, check muxsession.DatagramCheck) (int, error) {
	for i, b := range packets {
		if check != nil && !check(i, i+1) {
			return i, muxsession.ErrDatagramRefused
		}
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if _, err := p.WriteTo(b, p.remote); err != nil {
			return i, err
		}
	}
	if len(packets) > 1 {
		p.batched.Add(uint64(len(packets)))
	}
	return len(packets), nil
}

func (p *pipelinePackets) ReceiveDatagrams(ctx context.Context, dst []muxsession.OwnedDatagram) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	select {
	case b := <-p.in:
		dst[0] = muxsession.OwnedDatagram{Data: b}
	case <-p.closed:
		return 0, net.ErrClosed
	case <-p.interrupt:
		return 0, os.ErrDeadlineExceeded
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	n := 1 + min(len(p.in), len(dst)-1)
	for i := 1; i < n; i++ {
		dst[i] = muxsession.OwnedDatagram{Data: <-p.in}
	}
	return n, nil
}

func (p *pipelinePackets) ReadFrom(b []byte) (int, net.Addr, error) {
	var one [1]muxsession.OwnedDatagram
	_, err := p.ReceiveDatagrams(context.Background(), one[:])
	return copy(b, one[0].Data), p.remote, err
}

// quic.Transport interrupts its borrowed reader on shutdown.
func (p *pipelinePackets) SetReadDeadline(at time.Time) error {
	if at.After(time.Now()) {
		return errors.ErrUnsupported
	}
	if !at.IsZero() {
		select {
		case p.interrupt <- struct{}{}:
		default:
		}
	}
	return nil
}

func (*pipelinePackets) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (*pipelinePackets) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
