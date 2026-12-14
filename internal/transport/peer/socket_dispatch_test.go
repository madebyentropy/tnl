//go:build !js || !wasm

package peer

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type socketDispatchPacket struct {
	data []byte
	addr net.Addr
}

type socketDispatchSource struct {
	packets chan socketDispatchPacket
	done    chan struct{}
	once    sync.Once
}

func (p *socketDispatchSource) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case packet := <-p.packets:
		return copy(b, packet.data), packet.addr, nil
	case <-p.done:
		return 0, nil, net.ErrClosed
	}
}

func (*socketDispatchSource) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (*socketDispatchSource) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:8000"))
}
func (p *socketDispatchSource) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}
func (*socketDispatchSource) SetDeadline(time.Time) error      { return nil }
func (*socketDispatchSource) SetReadDeadline(time.Time) error  { return nil }
func (*socketDispatchSource) SetWriteDeadline(time.Time) error { return nil }

func TestSocketTransportFailureStopsICEBeforeOwnerClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		physical := &socketDispatchSource{done: make(chan struct{})}
		socket, err := ListenSocketPacket(t.Context(), physical)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		mux := &agentICEMux{socketICEMux: socket.mux}
		conn := unitICEConn(t, mux, "waiting")
		synctest.Wait()
		// no outgoing traffic or owner cancellation starts or stops the reader.
		_ = physical.Close()
		synctest.Wait()
		for name, done := range map[string]<-chan struct{}{
			"agent": conn.done, "transport": mux.done, "writer": mux.writeDone,
		} {
			select {
			case <-done:
			default:
				t.Errorf("%s still running after physical read failure", name)
			}
		}
		if _, err := mux.GetConn("later", physical.LocalAddr()); err == nil {
			t.Fatal("admitted ICE after transport failure")
		}
	})
}

func TestSocketDispatchPreservesAvailablePeerQueueCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		physical := &socketDispatchSource{packets: make(chan socketDispatchPacket, 2*iceSocketQueue), done: make(chan struct{})}
		socket, err := ListenSocketPacket(ctx, physical)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		mux := &agentICEMux{socketICEMux: socket.mux}
		first := unitICEConn(t, mux, "first")
		sibling := unitICEConn(t, mux, "sibling")
		remote := netip.MustParseAddrPort("127.0.0.1:9000")
		other := netip.MustParseAddrPort("127.0.0.1:9001")
		entered, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		gate := sync.OnceFunc(func() { close(entered); <-release })
		socket.mux.mu.Lock()
		first.session.remotes[remote] = first.icePacketConn
		sibling.session.remotes[other] = sibling.icePacketConn
		// hold the first admission to force a burst ahead of the consumer.
		// production authentication does not wait; this gate controls ordering.
		first.acceptPacket = func([]byte) bool { gate(); return true }
		socket.mux.mu.Unlock()
		// join startup before holding dispatch: pion's discovery reader takes
		// the mux mutex once, which is not a durable synctest wait.
		synctest.Wait()
		physical.packets <- socketDispatchPacket{[]byte{0, 0}, net.UDPAddrFromAddrPort(remote)}
		<-entered
		for i := 1; i < iceSocketQueue; i++ {
			physical.packets <- socketDispatchPacket{[]byte{0, byte(i)}, net.UDPAddrFromAddrPort(remote)}
		}
		synctest.Wait()
		unblock()
		synctest.Wait()
		if got := len(first.queue); got != iceSocketQueue {
			t.Fatalf("available per-peer capacity lost packets before ICE admission: got %d want %d; socket=%+v", got, iceSocketQueue, socket.Stats())
		}
		if got := socket.Stats(); got != (SocketStats{}) {
			t.Fatal("a burst within the peer's existing bound exhausted a shared queue", got)
		}
		// a full peer still drops new input without blocking a sibling.
		physical.packets <- socketDispatchPacket{[]byte{0, 255}, net.UDPAddrFromAddrPort(remote)}
		physical.packets <- socketDispatchPacket{[]byte{0, 42}, net.UDPAddrFromAddrPort(other)}
		synctest.Wait()
		if len(first.queue) != iceSocketQueue || len(sibling.queue) != 1 || socket.Stats().ICEQueueDrops != 1 {
			t.Fatal("queue exhaustion changed bounds or blocked a sibling", len(first.queue), len(sibling.queue), socket.Stats())
		}
		for i := range iceSocketQueue {
			if b := readICEPacket(t, first); len(b) != 2 || b[1] != byte(i) {
				t.Fatal("burst input was reordered or overwritten", i, b)
			}
		}
		if b := readICEPacket(t, sibling); len(b) != 2 || b[1] != 42 {
			t.Fatal("sibling input was changed", b)
		}
		if err := socket.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
