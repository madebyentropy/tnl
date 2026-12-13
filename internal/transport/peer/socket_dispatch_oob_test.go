//go:build !js || !wasm

package peer

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

func TestSocketDispatchBatchRetainsQUICStorageAndMetadata(t *testing.T) {
	remote := netip.MustParseAddrPort("127.0.0.1:9000")
	var received [][]byte
	p := &socketPacketDispatch{dispatch: func(b []byte, addr netip.AddrPort) {
		if addr != remote {
			t.Fatal("dispatch changed source", addr)
		}
		received = append(received, bytes.Clone(b))
	}}
	messages := make([]ipv4.Message, 4)
	storage := make([]*byte, len(messages))
	for i := range messages {
		messages[i] = ipv4.Message{Buffers: [][]byte{make([]byte, 32)}, OOB: make([]byte, 16)}
		storage[i] = &messages[i].Buffers[0][0]
	}
	calls := 0
	oob := &socketPacketDispatchOOB{socketPacketDispatch: p, batch: func(messages []ipv4.Message, flags int) (int, error) {
		calls++
		if flags != 17 {
			t.Fatal("batch flags were lost", flags)
		}
		for i := range messages {
			m := &messages[i]
			first := byte(0)
			if calls == 2 && i%2 == 1 {
				first = byte(0x40 * i)
			}
			m.N = copy(m.Buffers[0], []byte{first, byte(i)})
			m.NN = copy(m.OOB, []byte{byte(i), byte(calls)})
			m.Flags, m.Addr = 100+i, net.UDPAddrFromAddrPort(remote)
		}
		return len(messages), nil
	}}
	n, err := oob.ReadBatch(messages, 17)
	if err != nil || n != 2 || calls != 2 || len(received) != 6 {
		t.Fatal("batch did not drain non-QUIC input before returning QUIC", n, err, calls, received)
	}
	for i, index := range []int{1, 3} {
		m := &messages[i]
		if &m.Buffers[0][0] != storage[i] || !bytes.Equal(m.Buffers[0][:m.N], []byte{byte(0x40 * index), byte(index)}) ||
			!bytes.Equal(m.OOB[:m.NN], []byte{byte(index), 2}) || m.Flags != 100+index || m.Addr.String() != remote.String() {
			t.Fatal("QUIC packet storage, source, flags, or ancillary data changed", i, m)
		}
	}
	if !slices.Equal(received[4], []byte{0, 0}) || !slices.Equal(received[5], []byte{0, 2}) {
		t.Fatal("compacting QUIC packets overwrote already dispatched input", received)
	}
	if n, err := oob.ReadBatch(nil, 0); n != 0 || err != nil || calls != 2 {
		t.Fatal("empty batch started a physical read", n, err, calls)
	}
	failure := errors.New("physical batch failed")
	oob.batch = func([]ipv4.Message, int) (int, error) { return 0, failure }
	if _, err := oob.ReadBatch(messages, 17); err != failure {
		t.Fatal("physical read failure was lost", err)
	}
}

type socketDispatchOOBSource struct {
	net.PacketConn
	readSizes, writeSizes []int
	calls                 int
}

func (*socketDispatchOOBSource) SyscallConn() (syscall.RawConn, error) {
	return nil, errors.ErrUnsupported
}
func (s *socketDispatchOOBSource) SetReadBuffer(size int) error {
	s.readSizes = append(s.readSizes, size)
	return nil
}
func (s *socketDispatchOOBSource) SetWriteBuffer(size int) error {
	s.writeSizes = append(s.writeSizes, size)
	return nil
}
func (s *socketDispatchOOBSource) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	s.calls++
	first := byte(0)
	if s.calls > 1 {
		first = 0x40
	}
	return copy(b, []byte{first, 42}), copy(oob, []byte{7, 8}), 9, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}, nil
}
func (*socketDispatchOOBSource) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if !bytes.Equal(b, []byte{0x40, 1}) || !bytes.Equal(oob, []byte{2, 3}) || addr.Port != 9000 {
		return 0, 0, ErrConfiguration
	}
	return len(b), len(oob), nil
}

func TestSocketDispatchRetainsOOBReadsWritesAndBufferSettings(t *testing.T) {
	physical := new(socketDispatchOOBSource)
	dispatched := 0
	packet := (&socketPacketDispatch{PacketConn: physical, dispatch: func(b []byte, _ netip.AddrPort) {
		dispatched++
		if !bytes.Equal(b, []byte{0, 42}) {
			t.Fatal("non-QUIC packet changed", b)
		}
	}}).packetConn()
	oob, ok := packet.(quic.OOBCapablePacketConn)
	if !ok {
		t.Fatal("dispatch lost physical OOB capability")
	}
	var b, metadata [32]byte
	n, nn, flags, addr, err := oob.ReadMsgUDP(b[:], metadata[:])
	if err != nil || n != 2 || nn != 2 || flags != 9 || addr.Port != 9000 || dispatched != 1 ||
		!bytes.Equal(b[:n], []byte{0x40, 42}) || !bytes.Equal(metadata[:nn], []byte{7, 8}) {
		t.Fatal("OOB read changed QUIC or bypassed dispatch", n, nn, flags, addr, err, dispatched)
	}
	if _, _, err := oob.WriteMsgUDP([]byte{0x40, 1}, []byte{2, 3}, addr); err != nil {
		t.Fatal("OOB write changed packet or ancillary data", err)
	}
	if err := oob.SetReadBuffer(1234); err != nil {
		t.Fatal(err)
	}
	if err := packet.(*socketPacketDispatchOOB).SetWriteBuffer(5678); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(physical.readSizes, []int{1234}) || !slices.Equal(physical.writeSizes, []int{5678}) {
		t.Fatal("dispatch lost physical buffer settings", physical.readSizes, physical.writeSizes)
	}
}

type socketDispatchBatchSource struct {
	*socketDispatchOOBSource
	batches int
}

func (s *socketDispatchBatchSource) ReadBatch(messages []ipv4.Message, flags int) (int, error) {
	s.batches++
	if flags != 17 {
		return 0, ErrConfiguration
	}
	m := &messages[0]
	n, nn, packetFlags, addr, err := s.ReadMsgUDP(m.Buffers[0], m.OOB)
	m.N, m.NN, m.Flags, m.Addr = n, nn, packetFlags, addr
	return 1, err
}

func TestSocketDispatchRetainsAnExistingPhysicalBatchReader(t *testing.T) {
	physical := &socketDispatchBatchSource{socketDispatchOOBSource: new(socketDispatchOOBSource)}
	dispatched := 0
	packet := (&socketPacketDispatch{PacketConn: physical, dispatch: func([]byte, netip.AddrPort) { dispatched++ }}).packetConn()
	messages := []ipv4.Message{{Buffers: [][]byte{make([]byte, 32)}, OOB: make([]byte, 16)}}
	n, err := packet.(*socketPacketDispatchOOB).ReadBatch(messages, 17)
	if err != nil || n != 1 || physical.batches != 2 || dispatched != 1 || messages[0].Buffers[0][0] != 0x40 {
		t.Fatal("dispatch bypassed the physical batch reader", n, err, physical.batches, dispatched)
	}
}

func TestSocketDispatchClassifiesBeforeICEAdmission(t *testing.T) {
	remote := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:9000"))
	for _, test := range []struct {
		name     string
		data     []byte
		addr     net.Addr
		consumed bool
		admitted bool
	}{
		{"empty", nil, remote, false, false},
		{"non-quic", []byte{0}, remote, true, true},
		{"stun", []byte{0, 1, 2}, remote, true, true},
		{"short-quic", []byte{0x40}, remote, false, false},
		{"long-quic", []byte{0xc0}, remote, false, false},
		{"other", []byte{0x80}, remote, false, false},
		{"maximum", make([]byte, iceSocketPacketBytes), remote, true, true},
		{"oversized", make([]byte, iceSocketPacketBytes+1), remote, true, false},
		{"invalid-source", []byte{0}, &net.TCPAddr{}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			admitted := false
			packet := &socketPacketDispatch{dispatch: func([]byte, netip.AddrPort) { admitted = true }}
			if consumed := packet.consume(test.data, test.addr); consumed != test.consumed || admitted != test.admitted {
				t.Fatal("classification changed QUIC or admitted invalid ICE input", consumed, admitted)
			}
		})
	}
}
