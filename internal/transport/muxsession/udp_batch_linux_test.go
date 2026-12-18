package muxsession

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func fragmentBatch(addr net.Addr) []ipv4.Message {
	var ms []ipv4.Message
	for i, n := range []int{1158, 358, 1158, 358, 1158, 1158, 1158, 358, 150, 1158, 358} {
		data := bytes.Repeat([]byte{byte(i + 1)}, n)
		ms = append(ms, ipv4.Message{Addr: addr, Buffers: [][]byte{data}})
	}
	return ms
}

func TestUDPBatchPartialSegmentGroups(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4444}
	stop := errors.New("end of submission")
	ends := []int{0, 2, 4, 8, 9, 11}
	for n, end := range ends {
		ms := fragmentBatch(addr)
		var batch udpSegments
		groups := batch.pack(ms)
		if len(groups) != len(ends)-1 {
			t.Fatal("unexpected group count", len(groups))
		}
		for i := range n {
			for _, b := range groups[i].Buffers {
				groups[i].N += len(b)
			}
		}
		if got, err := submittedSegments(ms, groups[:n], stop); got != end || err != stop {
			t.Fatal("wrong accepted prefix", n, got, err)
		}
		for i, m := range ms {
			if i < end && m.N != len(m.Buffers[0]) || i >= end && m.N != 0 {
				t.Fatal("incorrect per-packet result", i, m.N)
			}
		}
		if n > 0 {
			groups[n-1].N--
			got, err := submittedSegments(ms, groups[:n], stop)
			if got != ends[n-1] || !errors.Is(err, stop) || !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("short group counted or error lost", got, err)
			}
		}
	}
}

func TestUDPBatchSegmentRouting(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4444}
	ms := fragmentBatch(addr)
	reply := (&ipv4.ControlMessage{Src: addr.IP}).Marshal()
	for i := range ms {
		ms[i].OOB = bytes.Clone(reply)
	}
	var batch udpSegments
	groups := batch.pack(ms)
	if len(groups) != 5 {
		t.Fatal("missing groups")
	}
	for _, group := range groups {
		if group.Addr != addr || !bytes.HasPrefix(group.OOB, reply) {
			t.Fatal("lost reply address")
		}
		if len(group.Buffers) == 1 {
			if len(group.OOB) != len(reply) {
				t.Fatal("added segmentation to a single packet")
			}
			continue
		}
		h, body, rest, err := unix.ParseOneSocketControlMessage(group.OOB[len(reply):])
		if err != nil || h.Level != unix.SOL_UDP || h.Type != unix.UDP_SEGMENT || len(body) != 2 ||
			int(binary.NativeEndian.Uint16(body)) != len(group.Buffers[0]) || len(rest) != 0 {
			t.Fatal("wrong segment size or metadata", err)
		}
	}
	ms[3].OOB = nil
	if batch.pack(ms) != nil {
		t.Fatal("combined different source addresses")
	}
	ms[3].OOB, ms[3].Addr = reply, &net.UDPAddr{IP: addr.IP, Port: addr.Port + 1}
	if batch.pack(ms) != nil {
		t.Fatal("combined different destinations")
	}
}

func TestUDPBatchFragmentOrder(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ms := fragmentBatch(conn.LocalAddr())
	write := UDPBatchWriter(conn)
	read := UDPBatchReader(conn)
	// let the reader establish its kernel capabilities before the first pair.
	if _, err := conn.WriteTo([]byte{1}, conn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	dst := []ipv4.Message{{Buffers: [][]byte{make([]byte, 1500)}, OOB: make([]byte, 128)}}
	if n, err := read(dst, 0); err != nil || n != 1 || dst[0].N != 1 {
		t.Fatal(n, err)
	}
	for sent := 0; sent < len(ms); {
		n, err := write(ms[sent:], 0)
		if err != nil || n <= 0 {
			t.Fatal(n, err)
		}
		sent += n
	}
	for i, m := range ms {
		n, err := read(dst, 0)
		if err != nil || n != 1 || dst[0].N != m.N || !bytes.Equal(dst[0].Buffers[0][:m.N], m.Buffers[0]) {
			t.Fatal("changed packet order, size or bytes", i, n, err)
		}
	}
}

func groupControl(size uint32) []byte {
	b := make([]byte, unix.CmsgSpace(4))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = unix.SOL_UDP, unix.UDP_GRO
	h.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(b[unix.CmsgLen(0):], size)
	return b
}

func TestUDPBatchGroupAcrossReads(t *testing.T) {
	g := newUDPGroups()
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4444}
	info := (&ipv4.ControlMessage{Src: from.IP}).Marshal()
	ecn := make([]byte, unix.CmsgSpace(1))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&ecn[0]))
	h.Level, h.Type = unix.IPPROTO_IP, unix.IP_TOS
	h.SetLen(unix.CmsgLen(1))
	ecn[unix.CmsgLen(0)] = 2
	m := &g.messages[0]
	m.Addr = from
	m.N = copy(m.Buffers[0], []byte{1, 2, 3, 0x40, 4, 5, 6})
	m.NN = copy(m.OOB, bytes.Join([][]byte{info, groupControl(3), ecn}, nil))
	g.messages[1].Addr = from // an ordinary empty datagram follows the group
	g.end = 2
	want := bytes.Join([][]byte{info, ecn}, nil)
	var storage [3]byte
	dst := []ipv4.Message{{Buffers: [][]byte{storage[:1], storage[1:]}, OOB: make([]byte, len(want))}}
	for i, data := range [][]byte{{1, 2, 3}, {0x40, 4, 5}, {6}, {}} {
		clear(storage[:])
		clear(dst[0].OOB)
		if n := g.take(dst); n != 1 {
			t.Fatal("lost packet", i, n)
		}
		got := dst[0]
		if !bytes.Equal(data, storage[:got.N]) || got.Addr.String() != "127.0.0.1:4444" || got.Flags != 0 {
			t.Fatal("wrong data, source or flags", i, got)
		}
		if i < 3 && !bytes.Equal(got.OOB[:got.NN], want) || i == 3 && got.NN != 0 {
			t.Fatal("wrong packet metadata", i, got.OOB[:got.NN])
		}
		if i == 1 {
			got.Addr.(*net.UDPAddr).Port++ // QUIC owns its address
		}
	}
	if g.take(dst) != 0 {
		t.Fatal("repeated a packet")
	}
}

func TestUDPBatchGroupRequiresCompleteBoundaries(t *testing.T) {
	g := newUDPGroups()
	for _, control := range [][]byte{
		groupControl(0), groupControl(7), groupControl(3)[:5], append(groupControl(3), groupControl(2)...),
	} {
		m := &g.messages[0]
		m.N, m.NN = 6, copy(m.OOB, control)
		if _, ok := groupSize(m); ok {
			t.Fatal("accepted invalid grouping information", control)
		}
	}
	for i, flags := range []int{unix.MSG_CTRUNC, unix.MSG_TRUNC, 0} {
		m := &g.messages[i]
		m.Flags, m.N = flags, copy(m.Buffers[0], []byte{byte(i), 2, 3, 4, 5})
		m.NN = copy(m.OOB, groupControl(3))
	}
	g.end = 3
	dst := []ipv4.Message{{Buffers: [][]byte{make([]byte, 2)}}, {Buffers: [][]byte{make([]byte, 2)}}}
	if g.take(dst) != 2 || dst[0].Flags != unix.MSG_TRUNC || dst[1].Flags != 0 ||
		!bytes.Equal(dst[0].Buffers[0], []byte{2, 2}) || !bytes.Equal(dst[1].Buffers[0], []byte{4, 5}) {
		t.Fatal("truncation changed packet boundaries or hid a valid suffix", dst)
	}
}

func TestUDPBatchGroupFallbackKeepsPacketBoundaries(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	}); err != nil {
		t.Fatal(err)
	}
	if optionErr != nil {
		t.Skip("UDP_GRO unavailable:", optionErr)
	}
	// force the single-receive path with grouping already active.
	r := linuxUDPReader{socket: conn, raw: raw, groups: newUDPGroups()}
	r.poll = func(uintptr) bool { r.errno = unix.EOPNOTSUPP; return true }
	ms := fragmentBatch(conn.LocalAddr())[:2]
	if n, err := UDPBatchWriter(conn)(ms, 0); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	dst := []ipv4.Message{{Buffers: [][]byte{make([]byte, 2048)}}}
	for i, m := range ms {
		n, err := r.read(dst, 0)
		if err != nil || n != 1 || !bytes.Equal(dst[0].Buffers[0][:dst[0].N], m.Buffers[0]) {
			t.Fatal("fallback changed packet boundaries", i, n, err)
		}
	}
}
