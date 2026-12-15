//go:build !js || !wasm

package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"golang.org/x/net/ipv4"
)

func TestDirectBurstHonorsAdmissionProbesAndFlushOnUDP(t *testing.T) {
	m, mux := unitICEMux(t)
	if runtime.GOOS == "linux" && m.batch == nil {
		t.Fatal("native Linux UDP socket did not enable batch writes")
	}
	remote, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	addr, _ := iceRemote(remote.LocalAddr())
	mux.acceptPacket = func([]byte) bool { return false }
	candidate := unitICEConn(t, mux, "burst")
	m.mu.Lock()
	candidate.session.remotes[addr] = candidate.icePacketConn
	m.mu.Unlock()
	d, err := m.nominate("burst", remote.LocalAddr(), testDirectConsent, func([]byte) ([]byte, bool) { return nil, false })
	if err != nil {
		t.Fatal(err)
	}
	e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	e.ctx = ctx
	defer func() { stop(); e.wait.Wait() }()
	until := time.Now().Add(time.Minute)
	consent := new(connectivityConsent)
	consent.until.Store(&until)
	key := connectivityPacketBinding{auth: tunnelv1.NewConnectorPeerDirectAuth([32]byte{2}), generation: 1, attempt: 1}
	verify := tunnelv1.NewPeerPacketAuth(e.config.Key)
	flushed := make(chan struct{})
	carrier := &directICE{socket: d, close: d.Close}
	carrier.connectivityCarrier = connectivityCarrier{Carrier: d, binding: key, consent: consent, sendAdmit: func(frame []byte) bool {
		packet, err := verify.Verify(frame)
		if err != nil {
			t.Error(err)
			return false
		}
		if packet.Sequence == 6 {
			select {
			case <-flushed:
			default:
				t.Error("data crossed the flush marker")
			}
		}
		return packet.Sequence != 2
	}}
	if err := e.installDirect(e.binding, carrier, consent.valid, carrier); err != nil {
		t.Fatal(err)
	}
	p := e.paths[Direct]
	p.ack, p.alive = time.Now(), true
	for i := uint64(1); i <= 6; i++ {
		kind := tunnelv1.PeerData
		if i == 4 {
			kind = tunnelv1.PeerProbeReply
		}
		e.enqueue(Direct, tunnelv1.PeerPacket{Kind: kind, Sequence: i, Total: 16, Payload: bytes.Repeat([]byte{byte(i)}, 16)}, p.revision)
		if i == 5 {
			p.queue <- queuedFrame{flushed: flushed}
		}
	}
	e.wait.Go(func() { e.sendLoop(Direct, p) })
	if err := e.flush(ctx, p); err != nil {
		t.Fatal(err)
	}
	if stats := e.Stats(Direct); stats.SentFrames != 5 || stats.DroppedFrames != 1 || !e.PathHealthy(Direct) {
		t.Fatal("local rejection changed submission counts or retired the path", stats)
	}
	key.role = 1
	for _, want := range []uint64{1, 3, 4, 5, 6} {
		frame, ok := key.open(readICEPacket(t, remote))
		got, err := verify.Verify(frame)
		if !ok || err != nil || got.Sequence != want || !bytes.Equal(got.Payload, bytes.Repeat([]byte{byte(want)}, 16)) {
			t.Fatal("out-of-order or invalid datagram", want, got.Sequence, err)
		}
	}
}

func TestSocketBatchPreservesAcceptedPrefixAndTerminalFailure(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
		err   error
	}{
		{"partial", 2, nil},
		{"failed suffix", 2, net.ErrClosed},
		{"terminal after prefix", 4, net.ErrClosed},
		{"failed syscall", -1, syscall.EMSGSIZE},
		{"no progress", 0, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, mux := unitICEMux(t)
			c := unitICEConn(t, mux, "burst")
			remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			// drive one writer turn without a competing consumer.
			writer := &socketICEMux{packet: m.packet, writes: make(chan *iceSocketWrite, 4)}
			var writes [4]*iceSocketWrite
			for i := range writes {
				request := c.newWrite(remote.LocalAddr().(*net.UDPAddr).AddrPort())
				request.data[0], request.size = byte(i+1), 1
				request.expires = time.Now().Add(time.Second)
				writes[i] = request
				if i != 0 {
					writer.writes <- request
				}
			}
			writes[0].burst = len(writes)
			batch := socketBatchWriter{send: func(messages []ipv4.Message, _ int) (int, error) {
				for i, msg := range messages {
					if msg.Buffers[0][0] != byte(i+1) || msg.Addr.String() != remote.LocalAddr().String() {
						t.Fatal("batch changed packet order or destination")
					}
					if i < test.count {
						messages[i].N = 1
					}
				}
				return test.count, test.err
			}}
			batch.write(writer, writes[0])
			for i, write := range writes {
				n, err := c.waitWrite(write)
				switch {
				case test.count == len(writes) && i == len(writes)-1:
					if n != 1 || err != test.err {
						t.Fatal("lost the final submission or its terminal error", n, err)
					}
				case i < test.count:
					if n != 1 || err != nil {
						t.Fatal("lost a completed send", n, err)
					}
				case test.err != nil:
					if n != 0 || err != test.err {
						t.Fatal("hid the socket failure", n, err)
					}
				case test.count == 0:
					if n != 0 || err != io.ErrShortWrite {
						t.Fatal("accepted a zero-length submission", n, err)
					}
				default:
					if n != 1 || err != nil || !bytes.Equal(readICEPacket(t, remote), []byte{byte(i + 1)}) {
						t.Fatal("replayed accepted data or lost the unsent suffix", n, err)
					}
				}
			}
		})
	}
}

func TestDirectWriteOnlyDeclinesAnOversizedDatagram(t *testing.T) {
	large := tunnelv1.MaxWholeDirectBytes
	sizeErr := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.EMSGSIZE)}
	if err := directWriteResult(large, 0, sizeErr); err != ErrFrameDropped {
		t.Fatal("size failure retired the path", err)
	}
	joined := errors.Join(sizeErr, net.ErrClosed)
	for _, failure := range []error{joined, net.ErrClosed, os.ErrDeadlineExceeded} {
		if err := directWriteResult(large, 0, failure); err != failure {
			t.Fatal("large write hid socket failure", err)
		}
	}
	if err := directWriteResult(tunnelv1.MaxConnectorPeerDirectBytes, 0, sizeErr); err != sizeErr {
		t.Fatal("ordinary packet hid socket failure", err)
	}
	if err := directWriteResult(large, 0, nil); err != io.ErrShortWrite {
		t.Fatal("zero-byte write was mistaken for a size failure", err)
	}
}

type socketBlockedPacket struct {
	net.PacketConn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *socketBlockedPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case c.entered <- struct{}{}:
	default:
	}
	<-c.release
	return c.PacketConn.WriteTo(b, addr)
}

func (c *socketBlockedPacket) unblock() { c.once.Do(func() { close(c.release) }) }

func (c *socketBlockedPacket) Close() error {
	c.unblock()
	return c.PacketConn.Close()
}

func blockedSocketFixture(t *testing.T) (*Socket, *socketBlockedPacket) {
	t.Helper()
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blocked := &socketBlockedPacket{PacketConn: packet, entered: make(chan struct{}, 1), release: make(chan struct{})}
	socket, err := ListenSocketPacket(t.Context(), blocked)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := socket.Close(); err != nil {
			t.Error(err)
		}
	})
	return socket, blocked
}

func awaitSocketBlockedWrite(t *testing.T, blocked *socketBlockedPacket) {
	t.Helper()
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("physical write did not start")
	}
}

func TestNominatedBurstRechecksConsentBehindBlockedSocketWrite(t *testing.T) {
	socket, blocked := blockedSocketFixture(t)
	defer blocked.unblock()
	mux := &agentICEMux{socketICEMux: socket.mux, acceptPacket: func([]byte) bool { return false }}
	sibling := unitICEConn(t, mux, "sibling")
	selected := unitICEConn(t, mux, "selected")
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	addr := remote.LocalAddr().(*net.UDPAddr).AddrPort()
	socket.mux.mu.Lock()
	selected.session.remotes[addr] = selected.icePacketConn
	socket.mux.mu.Unlock()
	consent := new(connectivityConsent)
	until := time.Now().Add(time.Minute)
	consent.until.Store(&until)
	d, err := socket.mux.nominate("selected", remote.LocalAddr(), consent.valid, func([]byte) ([]byte, bool) { return nil, false })
	if err != nil {
		t.Fatal(err)
	}
	predecessor := sibling.newWrite(addr)
	predecessor.data[0], predecessor.size = 1, 1
	if err := sibling.submitWrites([]*iceSocketWrite{predecessor}, until); err != nil {
		t.Fatal(err)
	}
	awaitSocketBlockedWrite(t, blocked)
	var writes [directBurst]*iceSocketWrite
	for i := range writes {
		request := d.conn.newWrite(addr)
		request.data[0], request.size = 2, 1
		writes[i] = request
	}
	if err := d.conn.submitWrites(writes[:], until); err != nil {
		t.Fatal(err)
	}
	consent.lost.Store(true)
	blocked.unblock()
	if _, err := sibling.waitWrite(predecessor); err != nil {
		t.Fatal(err)
	}
	for _, request := range writes {
		if n, err := d.conn.waitWrite(request); n != 0 || err != ErrFrameDropped {
			t.Fatal("queued burst outlived consent", n, err)
		}
	}
	if _, err := sibling.WriteTo([]byte{3}, remote.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []byte{1, 3} {
		if got := readICEPacket(t, remote); !bytes.Equal(got, []byte{want}) {
			t.Fatal("expired packet reached the wire or broke a sibling", got)
		}
	}
}

func TestSocketICEBlockedWriteRetiresLocallyAndPreservesSibling(t *testing.T) {
	for _, mode := range []string{"close", "deadline", "budget"} {
		t.Run(mode, func(t *testing.T) {
			socket, blocked := blockedSocketFixture(t)
			mux := &agentICEMux{socketICEMux: socket.mux}
			c, sibling := unitICEConn(t, mux, "blocked"), unitICEConn(t, mux, "sibling")
			remote, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			frame := []byte{1, 2, 3}
			result := make(chan error, 1)
			go func() { _, err := c.WriteTo(frame, remote.LocalAddr()); result <- err }()
			awaitSocketBlockedWrite(t, blocked)
			want := os.ErrDeadlineExceeded
			switch mode {
			case "close":
				want = net.ErrClosed
				_ = c.Close()
			case "deadline":
				_ = c.SetWriteDeadline(time.Now())
			}
			select {
			case err := <-result:
				if !errors.Is(err, want) {
					t.Fatal("blocked write did not retire locally", err)
				}
			case <-time.After(time.Second):
				t.Fatal("logical retirement waited for the physical write")
			}
			// the caller may reuse its buffer immediately after cancellation. the
			// socket still owns any physical write until it completes or is closed.
			frame[1] = 9
			blocked.unblock()
			if got := readICEPacket(t, remote); !bytes.Equal(got, []byte{1, 2, 3}) {
				t.Fatal("retired write retained the caller's buffer", got)
			}
			if _, err := sibling.WriteTo([]byte{4}, remote.LocalAddr()); err != nil {
				t.Fatal("logical retirement changed the sibling's socket or deadline", err)
			}
			if got := readICEPacket(t, remote); !bytes.Equal(got, []byte{4}) {
				t.Fatal("sibling could not use the physical socket", got)
			}
		})
	}
}

func TestSocketICEBlockedDiscoveryJoinsWithoutWaitingForPhysicalWrite(t *testing.T) {
	socket, blocked := blockedSocketFixture(t)
	url, err := stun.ParseURI("stun:127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := socket.NewICE([]*stun.URI{url}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.GracefulClose()
	if err := agent.OnCandidate(func(ice.Candidate) {}); err != nil {
		t.Fatal(err)
	}
	if err := agent.GatherCandidates(); err != nil {
		t.Fatal(err)
	}
	awaitSocketBlockedWrite(t, blocked)
	closed := make(chan error, 1)
	go func() { closed <- agent.GracefulClose() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the agent waited for a blocked physical discovery write")
	}
	socket.mux.mu.Lock()
	pending := socket.mux.discoveries
	socket.mux.mu.Unlock()
	if pending != 0 {
		t.Fatal("agent close retained a discovery caller", pending)
	}
	blocked.unblock()
	sibling := unitICEConn(t, &agentICEMux{socketICEMux: socket.mux}, "sibling")
	if _, err := sibling.WriteTo([]byte{1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err != nil {
		t.Fatal("canceling discovery closed or expired the sibling's socket", err)
	}
}

func TestSocketICEWriteQueueIsBoundedAndSocketCloseJoinsPhysicalWriter(t *testing.T) {
	socket, blocked := blockedSocketFixture(t)
	c := unitICEConn(t, &agentICEMux{socketICEMux: socket.mux}, "blocked")
	remote := netip.MustParseAddrPort("127.0.0.1:9")
	result := make(chan error, 1)
	go func() { _, err := c.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); result <- err }()
	awaitSocketBlockedWrite(t, blocked)
	for range iceSocketQueue {
		socket.mux.writes <- &iceSocketWrite{conn: c.icePacketConn, data: [iceSocketPacketBytes]byte{1}, size: 1, remote: remote, expires: time.Now().Add(time.Second), result: make(chan iceSocketWriteResult, 1)}
	}
	if _, err := c.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); !errors.Is(err, ErrConfiguration) {
		t.Fatal("blocked physical writer admitted an unbounded queue", err)
	}
	direct := newICEPacketConn(socket.mux, "nominated", nil)
	direct.consent = testDirectConsent
	if err := direct.submitWrites([]*iceSocketWrite{direct.newWrite(remote)}, time.Now().Add(time.Second)); err != ErrFrameDropped {
		t.Fatal("direct queue saturation should only decline the local send", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- socket.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("socket close did not interrupt and join the physical writer")
	}
	select {
	case <-socket.mux.writeDone:
		if len(socket.mux.writes) != 0 {
			t.Fatal("closed socket retained queued writes")
		}
	default:
		t.Fatal("socket close returned before the writer joined")
	}
	select {
	case <-result:
	case <-time.After(time.Second):
		t.Fatal("socket close left its logical writer blocked")
	}
}
