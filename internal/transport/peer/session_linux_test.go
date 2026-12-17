package peer

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestSessionSocketBorrowsConfigurationOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	socket, err := ListenSocket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	p := newSessionPacketPair(t, ctx)
	for i, e := range p.packets {
		for _, policy := range []net.PacketConn{struct{ net.PacketConn }{socket.packet}, &socketDispatchOOBSource{PacketConn: socket.packet}} {
			fallback := NewSocketSessionTransport(e, &Socket{packet: policy})
			if fallback.transport.Conn != e || fallback.remote != e.RemoteAddr() {
				t.Fatal("unwrapped socket policy or lost logical address")
			}
		}
		p.transports[i] = NewSocketSessionTransport(e, socket)
		if p.transports[i].endpointPacketIO() {
			if p.transports[i].transport.Conn != e || p.transports[i].remote != e.RemoteAddr() {
				t.Fatal("endpoint packet I/O borrowed the UDP socket")
			}
		} else if _, ok := p.transports[i].transport.Conn.(*sessionPacketConn); !ok {
			t.Fatal("native UDP socket did not enable inner QUIC batches")
		}
	}
	p.connect(t, ctx, 1)
	left, err := p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.Write([]byte("ready")); err != nil {
		t.Fatal(err)
	}
	right, err := p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var b [5]byte
	if _, err := io.ReadFull(right, b[:]); err != nil || string(b[:]) != "ready" {
		t.Fatal("single packet did not traverse the memory carriers", b, err)
	}
	for i, stream := range []muxsession.Stream{left, right} {
		e := p.packets[i]
		if stream.LocalAddr() != e.LocalAddr() || stream.RemoteAddr() != e.RemoteAddr() ||
			p.sessions[i].(muxsession.AcceptedPeer).RemoteAddr() != e.RemoteAddr() {
			t.Fatal("private QUIC address escaped the transport")
		}
		_ = stream.Close()
		_ = p.sessions[i].Close()
		_ = p.transports[i].Close()
	}
	if err := socket.packet.SetDeadline(time.Time{}); err != nil {
		t.Fatal("session closed the physical socket", err)
	}
}

func sessionControl(level, kind int32, body []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(body)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, kind
	h.SetLen(unix.CmsgLen(len(body)))
	copy(b[unix.CmsgLen(0):], body)
	return b
}

func TestSessionSegmentsValidateBeforeSubmission(t *testing.T) {
	e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
	c := &sessionPacketConn{Endpoint: e, remote: &net.UDPAddr{IP: net.IPv4zero, Port: 2}}
	segments := func(size uint16) []byte {
		return sessionControl(unix.SOL_UDP, unix.UDP_SEGMENT, binary.NativeEndian.AppendUint16(nil, size))
	}
	oob := segments(3)
	data := []byte("abcdefg")
	for _, bad := range [][]byte{
		{1}, oob[:unix.CmsgLen(1)], append(segments(3), oob...), segments(0),
		segments(tunnelv1.MaxPeerPacketBytes + 1), sessionControl(unix.IPPROTO_IP, unix.IP_TOS, []byte{4}),
		sessionControl(unix.SOL_UDP, unix.UDP_SEGMENT, []byte{3}), sessionControl(unix.IPPROTO_IP, unix.IP_PKTINFO, nil),
	} {
		if n, _, err := c.WriteMsgUDP(data, bad, c.remote); n != 0 || !errors.Is(err, tunnelv1.ErrPeerPacket) {
			t.Fatal("accepted malformed control message", n, err)
		}
	}
	if n, _, err := c.WriteMsgUDP(make([]byte, 65), segments(1), c.remote); n != 0 || err == nil {
		t.Fatal("accepted oversized train")
	}
	if n, _, err := c.WriteMsgUDP(data, oob, &net.UDPAddr{IP: net.IPv4zero, Port: 1}); n != 0 || err == nil {
		t.Fatal("changed peer")
	}
	oob = append(oob, sessionControl(unix.IPPROTO_IP, unix.IP_TOS, []byte{2})...)
	if n, nn, err := c.WriteMsgUDP(data, oob, c.remote); n != len(data) || nn != len(oob) || err != nil {
		t.Fatal(n, nn, err)
	}
	queue := &e.paths[Direct].queue
	if queue.count != 3 {
		t.Fatal("unexpected submissions", queue.count)
	}
	for _, want := range []string{"abc", "def", "g"} {
		frame := queue.pop()
		packet, err := tunnelv1.VerifyPeerPacketFrame(frame.data, e.config.Key)
		if err != nil || string(packet.Payload) != want {
			t.Fatal("lost segment boundary or authentication", err)
		}
		frame.buffer.release()
	}
}

func TestSessionSegmentsStopAtAcceptedPrefix(t *testing.T) {
	for _, fence := range []string{"deadline", "close", "suspend"} {
		t.Run(fence, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
				e.ctx, e.cancel = context.WithCancel(t.Context())
				defer e.Close()
				e.write.changed = make(chan struct{})
				p := e.paths[Direct]
				p.pacer = newPacketPacer()
				c := &sessionPacketConn{Endpoint: e, remote: &net.UDPAddr{IP: net.IPv4zero, Port: 2}}
				oob := sessionControl(unix.SOL_UDP, unix.UDP_SEGMENT, binary.NativeEndian.AppendUint16(nil, 1))
				done := make(chan struct{})
				var n int
				var err error
				go func() {
					defer close(done)
					n, _, err = c.WriteMsgUDP(make([]byte, directBurst+1), oob, c.remote)
				}()
				synctest.Wait()
				if p.queue.count != directBurst {
					t.Fatal("sender did not pause at the burst boundary")
				}
				want, cause := directBurst, os.ErrDeadlineExceeded
				switch fence {
				case "deadline":
					_ = c.SetWriteDeadline(time.Now())
				case "close":
					e.cancel()
					cause = net.ErrClosed
				case "suspend":
					e.SuspendBinding()
					// as for a scalar write, a suspended binding drops the tail.
					want, cause = directBurst+1, nil
				}
				<-done
				if n != want || !errors.Is(err, cause) || p.queue.count != directBurst || e.paths[RelayA].queue.count != 0 {
					t.Fatal("repeated a prefix or submitted the fenced tail", n, err)
				}
			})
		})
	}
}

func TestSessionReadBatchCommitsOnlyCurrentPackets(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	e := &Endpoint{ctx: ctx, cancel: cancel, bindingActive: true, input: testInput(4)}
	e.read.changed = make(chan struct{})
	defer e.Close()
	c := &sessionPacketConn{Endpoint: e, remote: &net.UDPAddr{IP: net.IPv4zero, Port: 2}}
	slot := NewCarrierSlot()
	defer slot.Close()
	old := slot.Generation()
	a, b := memoryPair()
	defer b.Close()
	if err := slot.Install(a); err != nil {
		t.Fatal(err)
	}
	var ms [4]ipv4.Message
	var storage [4]countedPacket
	for i := range ms {
		storage[i].data = []byte{byte(i + 1)}
		packet := queuedPacket{data: storage[i].data, buffer: &storage[i], revision: slot.Generation()}
		switch i {
		case 1:
			packet.epoch++
		case 2:
			packet.revision = old
		}
		e.input.Push([]queuedPacket{packet})
		ms[i] = ipv4.Message{Buffers: [][]byte{{0}}, NN: 10, Flags: unix.MSG_TRUNC}
	}
	if n, err := c.ReadBatch(ms[:], 0); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	for i, want := range []byte{1, 4} {
		m := ms[i]
		if m.Addr != c.remote || m.N != 1 || m.NN != 0 || m.Flags != 0 || m.Buffers[0][0] != want {
			t.Fatal("stale data or metadata reached QUIC", m)
		}
	}
	for _, b := range storage {
		if b.releases != 1 {
			t.Fatal("packet ownership did not end with the read")
		}
	}
	_ = c.SetReadDeadline(time.Now())
	if n, err := c.ReadBatch(ms[:], 0); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
}
