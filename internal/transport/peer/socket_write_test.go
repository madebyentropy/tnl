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
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"golang.org/x/net/ipv4"
)

func TestDirectBurstHonorsAdmissionProbesAndFlushOnUDP(t *testing.T) {
	m, mux := unitICEMux(t)
	if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && m.batch == nil {
		t.Fatal("native UDP socket did not enable batch writes")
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
	carrier := &directICE{endpoint: e, socket: d, close: d.Close}
	carrier.connectivityCarrier = connectivityCarrier{Carrier: d, binding: key, consent: consent, verify: verify, admit: func(packet tunnelv1.PeerPacket) bool {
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
			p.queue.publish([]queuedFrame{{flushed: flushed}})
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
		frame, ok := key.open(readICEPacket(t, remote), verify)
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
		{"policy declined batch", 0, errors.ErrUnsupported},
		{"policy failure", 0, errors.Join(errors.ErrUnsupported, net.ErrClosed)},
		{"failure after prefix", 2, errors.ErrUnsupported},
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
			burst := c.newBurst(remote.LocalAddr().(*net.UDPAddr).AddrPort(), 4)
			defer burst.release()
			burst.expires = time.Now().Add(time.Second)
			for i := range burst.requests {
				request := &burst.requests[i]
				request.data = []byte{byte(i + 1)}
			}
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
			batch.write(m, burst)
			if int(burst.completed.Load()) != len(burst.requests) {
				t.Fatal("missing physical results")
			}
			for i := range burst.requests {
				result := burst.requests[i].result
				n, err := result.n, result.err
				switch {
				case test.count == len(burst.requests) && i == len(burst.requests)-1:
					if n != 1 || err != test.err {
						t.Fatal("lost the final submission or its terminal error", n, err)
					}
				case i < test.count:
					if n != 1 || err != nil {
						t.Fatal("lost a completed send", n, err)
					}
				case test.err != nil && !(test.count == 0 && test.err == errors.ErrUnsupported):
					if n != 0 || err != test.err {
						t.Fatal("hid the socket failure", n, err)
					}
				case test.count == 0 && test.err == nil:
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

func TestDirectTurnRechecksAuthorityBetweenSocketBursts(t *testing.T) {
	for _, change := range []string{"continue", "revoke", "suspend", "size", "failure", "partial-revoke"} {
		t.Run(change, func(t *testing.T) {
			m, mux := unitICEMux(t)
			conn := unitICEConn(t, mux, "pipeline")
			e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
			p := e.paths[Direct]
			until := time.Now().Add(time.Second)
			p.size = &packetSize{until: until}
			consent := new(connectivityConsent)
			consent.until.Store(&until)
			key := tunnelv1.NewConnectorPeerDirectAuth([32]byte{2}).WithWholeDirect()
			c := &directICE{
				endpoint: e, socket: &nominatedSocket{conn: conn.icePacketConn, remote: netip.MustParseAddrPort("127.0.0.1:9001")},
				connectivityCarrier: connectivityCarrier{
					consent: consent, binding: connectivityPacketBinding{auth: key, generation: 1, attempt: 1},
				},
			}
			var revoked atomic.Bool
			c.admit = func(packet tunnelv1.PeerPacket) bool {
				return !revoked.Load() && packet.Payload == nil
			}
			var frames [directTurn]queuedFrame
			defer func() {
				for _, f := range frames {
					f.buffer.release()
				}
			}()
			for i := range frames {
				data := bytes.Repeat([]byte{byte(i)}, tunnelv1.MaxPeerPacketBytes)
				if !e.enqueueLocked(Direct, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: uint16(len(data)), Payload: data}, p.revision) {
					t.Fatal("could not stage outgoing packet")
				}
				frames[i] = p.queue.pop()
			}
			// the socket changes authority before completing its first burst.
			// preparing a suffix early must not give it permission to leave.
			var physical int
			verify := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeDirect()
			m.batch = &socketBatchWriter{send: func(messages []ipv4.Message, _ int) (int, error) {
				if len(messages) != directBurst {
					t.Errorf("physical turn grew to %d packets", len(messages))
				}
				if change == "partial-revoke" {
					messages = messages[:2]
				}
				for i, msg := range messages {
					wire := msg.Buffers[0]
					_, frame, err := key.Open(wire)
					packet, innerErr := verify.Verify(frame)
					if err != nil || innerErr != nil || packet.Sequence != uint64(physical+1) || len(packet.Payload) == 0 || packet.Payload[0] != byte(physical) {
						t.Errorf("invalid or reordered packet %d: %v %v", physical, err, innerErr)
					}
					physical++
					messages[i].N = len(wire)
				}
				switch change {
				case "revoke", "partial-revoke":
					revoked.Store(true)
				case "suspend":
					e.SuspendBinding()
				case "size":
					e.mu.Lock()
					p.size.until = time.Time{}
					e.mu.Unlock()
				case "failure":
					return len(messages), io.ErrUnexpectedEOF
				}
				return len(messages), nil
			}}
			want, wantErr := directBurst, ErrFrameDropped
			switch change {
			case "continue":
				want, wantErr = directTurn, nil
			case "failure":
				wantErr = io.ErrUnexpectedEOF
			case "partial-revoke":
				want = 2
			}
			n, err := c.sendPackets(frames[:], until)
			if n != want || err != wantErr || physical != want {
				t.Fatal("unexpected accepted prefix", n, err, physical)
			}
		})
	}
}

func TestDirectWriteRechecksQueuedBurstBeforeSubmission(t *testing.T) {
	for _, change := range []string{"revoke", "suspend", "replace", "size", "deadline"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// hold the writer until the endpoint has given up ownership.
				m := &socketICEMux{writes: make(chan *iceWriteBurst, 1), done: make(chan struct{}), writeDone: make(chan struct{})}
				m.batch = &socketBatchWriter{send: func([]ipv4.Message, int) (int, error) {
					t.Error("stale burst reached the socket")
					return 0, io.ErrUnexpectedEOF
				}}
				e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
				p := e.paths[Direct]
				until := time.Now().Add(time.Second)
				p.size = &packetSize{until: until}
				conn := newICEPacketConn(m, "queued", nil)
				consent := new(connectivityConsent)
				consent.until.Store(&until)
				allowed := true
				c := &directICE{
					endpoint: e, socket: &nominatedSocket{conn: conn, remote: netip.MustParseAddrPort("127.0.0.1:9001")},
					connectivityCarrier: connectivityCarrier{
						consent: consent, admit: func(tunnelv1.PeerPacket) bool { return allowed },
						binding: connectivityPacketBinding{auth: tunnelv1.NewConnectorPeerDirectAuth([32]byte{2}).WithWholeDirect(), generation: 1, attempt: 1},
					},
				}
				var frames [2]queuedFrame
				var events []PacketStage
				e.config.ObservePacket = func(event PacketEvent) { events = append(events, event.Stage) }
				for i := range frames {
					data := make([]byte, tunnelv1.MaxPeerPacketBytes)
					if !e.enqueueLocked(Direct, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: uint16(len(data)), Payload: data}, p.revision) {
						t.Fatal("could not stage outgoing packet")
					}
					frames[i] = p.queue.pop()
				}
				var n int
				var err error
				go func() { n, err = c.sendPackets(frames[:], until) }()
				synctest.Wait()
				if len(m.writes) != 1 || frames[0].buffer != nil || frames[1].buffer != nil {
					t.Fatal("socket did not take ownership")
				}
				want := ErrFrameDropped
				switch change {
				case "revoke":
					allowed = false
				case "suspend":
					e.SuspendBinding()
				case "replace":
					next, remote := memoryPair()
					defer remote.Close()
					if err := e.config.Direct.install(next, testDirectConsent); err != nil {
						t.Fatal(err)
					}
				case "size":
					p.size.until = time.Now()
				case "deadline":
					_ = conn.SetWriteDeadline(time.Now())
					want = os.ErrDeadlineExceeded
				}
				go m.writeLoop()
				synctest.Wait()
				close(m.done)
				<-m.writeDone
				if n != 0 || !errors.Is(err, want) || len(events) != 4 || events[0] != Attempted || events[1] != Attempted || events[2] != SendDropped || events[3] != SendDropped {
					t.Fatal("unexpected completion", n, err, events)
				}
			})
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

func TestDirectWriteObservationFollowsSocketAfterWaiterExpires(t *testing.T) {
	for _, prefix := range []int{0, 1} {
		t.Run([]string{"blocked-first", "accepted-prefix"}[prefix], func(t *testing.T) {
			checkDirectWriteTimeout(t, prefix)
		})
	}
}

func checkDirectWriteTimeout(t *testing.T, prefix int) {
	socket, blocked := blockedSocketFixture(t)
	defer blocked.unblock()
	if prefix != 0 {
		socket.mux.batch = &socketBatchWriter{send: func(messages []ipv4.Message, _ int) (int, error) {
			messages[0].N = len(messages[0].Buffers[0])
			return prefix, nil
		}}
	}
	conn := unitICEConn(t, &agentICEMux{socketICEMux: socket.mux}, "selected")
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	events := make(chan PacketEvent, 4)
	until := time.Now().Add(time.Minute)
	consent := new(connectivityConsent)
	consent.until.Store(&until)
	e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
	e.config.ObservePacket = func(e PacketEvent) { events <- e }
	c := &directICE{
		endpoint: e,
		socket:   &nominatedSocket{conn: conn.icePacketConn, remote: remote.LocalAddr().(*net.UDPAddr).AddrPort()},
		connectivityCarrier: connectivityCarrier{
			consent: consent,
			binding: connectivityPacketBinding{auth: tunnelv1.NewConnectorPeerDirectAuth([32]byte{2}), generation: 1, attempt: 1},
		},
	}
	frame, err := tunnelv1.NewPeerPacketAuth([32]byte{1}).Sign(tunnelv1.PeerPacket{
		BindingGeneration: 1, Path: Direct, Kind: tunnelv1.PeerData, Sequence: 1, Total: 3, Payload: []byte("abc"),
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan iceSocketWriteResult, 1)
	go func() {
		f := queuedFrame{data: frame, kind: tunnelv1.PeerData, revision: e.paths[Direct].revision}
		frames := []queuedFrame{f, f}
		n, err := c.sendPackets(frames[:prefix+1], until)
		done <- iceSocketWriteResult{n, err}
	}()
	awaitSocketBlockedWrite(t, blocked)
	if err := conn.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if result := <-done; result.n != prefix || !errors.Is(result.err, os.ErrDeadlineExceeded) {
		t.Fatal("waiter lost its prefix or deadline", result)
	}
	for range prefix + 1 {
		if len(events) == 0 || (<-events).Stage != Attempted {
			t.Fatal("missing attempted write")
		}
	}
	if prefix > 0 && (len(events) == 0 || (<-events).Stage != Submitted) {
		t.Fatal("missing completed prefix")
	}
	if len(events) != 0 {
		t.Fatal("classified an in-flight physical write")
	}
	blocked.unblock()
	readICEPacket(t, remote)
	select {
	case got := <-events:
		if got != (PacketEvent{DirectUDP, Direct, Submitted, tunnelv1.PeerData, 3}) {
			t.Fatal("lost physical submission after logical timeout", got)
		}
	case <-time.After(time.Second):
		t.Fatal("missing physical completion")
	}
}

func TestNominatedBurstRechecksConsentBehindBlockedSocketWrite(t *testing.T) {
	socket, blocked := blockedSocketFixture(t)
	defer blocked.unblock()
	if socket.mux.batch != nil {
		t.Fatal("batch writer bypassed the single-write wrapper")
	}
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
	predecessor := sibling.newBurst(addr, 1)
	predecessor.requests[0].data = []byte{1}
	if err := sibling.submitWrites(predecessor, until); err != nil {
		t.Fatal(err)
	}
	awaitSocketBlockedWrite(t, blocked)
	burst := d.conn.newBurst(addr, directBurst)
	for i := range burst.requests {
		request := &burst.requests[i]
		request.data = []byte{2}
	}
	if err := d.conn.submitWrites(burst, until); err != nil {
		t.Fatal(err)
	}
	consent.lost.Store(true)
	blocked.unblock()
	if err := predecessor.wait(); err != nil {
		t.Fatal(err)
	}
	if result := predecessor.requests[0].result; result.n != 1 || result.err != nil {
		t.Fatal(result)
	}
	predecessor.release()
	if err := burst.wait(); err != nil {
		t.Fatal(err)
	}
	for i := range burst.requests {
		if result := burst.requests[i].result; result.n != 0 || result.err != ErrFrameDropped {
			t.Fatal("queued burst outlived consent", result)
		}
	}
	burst.release()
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
	for range iceSocketQueue / directBurst {
		burst := c.newBurst(remote, directBurst)
		for i := range burst.requests {
			burst.requests[i].data = []byte{0}
		}
		if err := c.submitWrites(burst, time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); !errors.Is(err, ErrConfiguration) {
		t.Fatal("blocked physical writer admitted an unbounded queue", err)
	}
	direct := newICEPacketConn(socket.mux, "nominated", nil)
	direct.consent = testDirectConsent
	if err := direct.submitWrites(direct.newBurst(remote, 1), time.Now().Add(time.Second)); err != ErrFrameDropped {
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
		if len(socket.mux.writes) != 0 || socket.mux.queuedWrites.Load() != 0 {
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
