//go:build darwin || linux

package muxsession

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"golang.org/x/net/ipv4"
)

func TestUDPBatchSourcePortChangeAndEviction(t *testing.T) {
	_, writer, _, err := tunnelv1.NewRelayRecords(make([]byte, tunnelv1.RelayKeyBytes), false)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := writer.Seal(make([]byte, tunnelv1.MaxRelayUDPBytes), []byte("packet"))
	if err != nil {
		t.Fatal(err)
	}
	var sources udpSources
	ip := [4]byte{192, 0, 2, 1}
	first := sources.source(ip, 1234, wire)
	before := first.AddrPort()
	if got := sources.source(ip, 1234, []byte{tunnelv1.Version}); got != first {
		t.Fatal("direct dispatch did not reuse the immutable source")
	}
	for i := range DatagramBurst + 1 {
		port := 2000 + i
		if got := sources.source(ip, port, wire).AddrPort(); got.Addr() != before.Addr() || int(got.Port()) != port {
			t.Fatal("stale source after port change", got)
		}
	}
	// addresses delivered outside the non-QUIC dispatcher are caller-owned.
	for _, packet := range [][]byte{nil, {0x40}, {0x80}, {0xc0}} {
		other := sources.source(ip, 2001, packet)
		other.Port, other.IP[15] = 1000, 9
		if got := sources.source(ip, 2001, wire).AddrPort(); got.Addr() != before.Addr() || got.Port() != 2001 || first.AddrPort() != before {
			t.Fatal("previous source mutated by reuse", got, first)
		}
	}
}

func TestUDPBatch(t *testing.T) {
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	from, to := listen(), listen()
	write, read := UDPBatchWriter(from), UDPBatchReader(to)
	var out, in [DatagramBurst]ipv4.Message
	for i := range out {
		out[i] = ipv4.Message{Buffers: [][]byte{{byte(i), byte(i + 1)}}, Addr: to.LocalAddr()}
		in[i] = ipv4.Message{Buffers: [][]byte{make([]byte, 1500)}, OOB: make([]byte, 128)}
	}
	for sent := 0; sent < len(out); {
		n, err := write(out[sent:], 0)
		if err != nil || n == 0 {
			t.Fatal(n, err)
		}
		sent += n
	}
	for got := 0; got < len(out); {
		n, err := read(in[:], 0)
		if err != nil || n == 0 {
			t.Fatal(n, err)
		}
		for _, m := range in[:n] {
			if m.N != 2 || m.Buffers[0][0] != byte(got) || m.Buffers[0][1] != byte(got+1) || m.Addr.String() != from.LocalAddr().String() {
				t.Fatal("wrong message", got, m.N, m.Addr)
			}
			got++
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() { defer cancel(); _, _ = read(in[:], 0) }()
	_ = to.Close()
	<-ctx.Done()
}

func TestUDPBatchIPv6(t *testing.T) {
	socket, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("IPv6 loopback unavailable:", err)
	}
	defer socket.Close()
	if err := socket.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	out := []ipv4.Message{{Buffers: [][]byte{[]byte("packet")}, Addr: socket.LocalAddr()}}
	if n, err := UDPBatchWriter(socket)(out, relayBatchFlags); err != nil || n != 1 || out[0].N != len("packet") {
		t.Fatal("IPv6 submission", n, out[0].N, err)
	}
	var buf [16]byte
	n, from, err := socket.ReadFromUDP(buf[:])
	if err != nil || string(buf[:n]) != "packet" || from.String() != socket.LocalAddr().String() {
		t.Fatal("IPv6 delivery", n, from, err)
	}
}

func TestUDPBatchDualStackToIPv4(t *testing.T) {
	socket, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	local := socket.LocalAddr().(*net.UDPAddr)
	if local.IP.To4() != nil {
		t.Skip("dual-stack loopback unavailable")
	}
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	out := []ipv4.Message{{Buffers: [][]byte{[]byte("packet")}, Addr: receiver.LocalAddr()}}
	if n, err := UDPBatchWriter(socket)(out, relayBatchFlags); err != nil || n != 1 || out[0].N != len("packet") {
		t.Fatal("dual-stack submission", n, out[0].N, err)
	}
	var buf [16]byte
	n, from, err := receiver.ReadFromUDP(buf[:])
	if err != nil || string(buf[:n]) != "packet" || from.Port != local.Port || !from.IP.IsLoopback() {
		t.Fatal("dual-stack delivery", n, from, err)
	}
}
