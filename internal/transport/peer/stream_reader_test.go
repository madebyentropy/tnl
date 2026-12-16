package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type readyStream struct {
	net.Conn
	reads [][]byte
	end   error
}

func (s *readyStream) CloseWrite() error  { return s.Close() }
func (s *readyStream) Reset(uint32) error { return s.Close() }

func (s *readyStream) Read(b []byte) (int, error) {
	if len(s.reads) == 0 {
		return 0, errors.New("read past ready prefix")
	}
	chunk := s.reads[0]
	s.reads = s.reads[1:]
	n := copy(b, chunk)
	if n != len(chunk) {
		return n, io.ErrShortBuffer
	}
	if len(s.reads) == 0 {
		return n, s.end
	}
	return n, nil
}

func readyStreamPair(t *testing.T, destination *CarrierSlot) (*SharedStreamCarrier, *readyStream, func(uint64) []byte) {
	t.Helper()
	sender, receiver := sharedBinding(t, 1, RelayA)
	p := &StreamPair{binding: receiver, destination: destination, ctx: t.Context(),
		auth: tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, sender.Key)}
	p.owner = &SharedStreams{ctx: t.Context(), pairs: map[[16]byte]*StreamPair{sender.Delivery.Pair: p}}
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	s := &readyStream{Conn: local}
	c := &SharedStreamCarrier{pair: p, StreamCarrier: &StreamCarrier{Conn: s}}
	p.active = c
	return c, s, func(seq uint64) []byte {
		frame := signedPacket(t, sender, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: seq, Total: 1, Payload: []byte{byte(seq)}})
		b, err := p.auth.SealFrameTo(make([]byte, 2+tunnelv1.MaxPeerDeliveryBytes), sender.Delivery, frame)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

func TestSharedStreamPartialReadKeepsOriginalRevision(t *testing.T) {
	for _, split := range []int{1, 2, 60} {
		slot := NewCarrierSlot()
		c, s, wire := readyStreamPair(t, slot)
		before := slot.Generation()
		third := wire(3)
		s.reads = [][]byte{bytes.Join([][]byte{wire(1), wire(2), third[:split]}, nil)}
		var frames [4]ForwardDatagram
		n, err := c.receivePackets(t.Context(), frames[:])
		if err != nil || n != 2 || frames[0].revision != before || frames[1].revision != before {
			t.Fatal("partial tail delayed or changed a complete frame", split, n, err)
		}
		if err := slot.Install(nil); err != nil {
			t.Fatal(err)
		}
		after := slot.Generation()
		s.reads = [][]byte{bytes.Join([][]byte{third[split:], wire(4)}, nil)}
		s.end = io.EOF
		n, err = c.receivePackets(t.Context(), frames[2:])
		if err != nil || n != 2 || before == after || frames[2].revision != before || frames[3].revision != after {
			t.Fatal("partial frame inherited a replacement", split, n, err)
		}
		for i := range frames {
			p, ok := frames[i].Header()
			if !ok || p.Sequence != uint64(i+1) || !bytes.Equal(frames[i].wire, wire(uint64(i+1))) {
				t.Fatal("next read overwrote a retained frame", i)
			}
		}
		releaseDatagrams(frames[:])
		if n, err := c.receivePackets(t.Context(), frames[:]); n != 0 || err != io.EOF {
			t.Fatal("lost terminal read result", n, err)
		}
		_ = slot.Close()
	}
}

func TestSharedStreamIntroductionRetainsBufferedFramesAndAuthority(t *testing.T) {
	slot := NewCarrierSlot()
	defer slot.Close()
	c, s, wire := readyStreamPair(t, slot)
	p := c.pair
	p.active = nil
	p.pending = make(chan *SharedStreamCarrier, 1)
	var received []int
	p.binding.ObservePacket = func(e PacketEvent) { received = append(received, e.Bytes) }
	header, err := p.binding.Delivery.Header()
	if err != nil {
		t.Fatal(err)
	}
	s.reads = [][]byte{header[:], bytes.Join([][]byte{wire(1), wire(2), wire(3)}, nil)}
	before := slot.Generation()
	p.owner.AcceptIntroduction(t.Context(), s)
	if len(p.pending) != 1 || len(received) != 1 {
		t.Fatal("introduction must authenticate exactly one frame")
	}
	if err := slot.Install(nil); err != nil {
		t.Fatal(err)
	}
	p.binding.AdmitPacket = func(packet tunnelv1.PeerPacket) bool { return packet.Sequence != 2 }
	accepted, err := p.Accept(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var frames [directBurst]ForwardDatagram
	n, err := accepted.receivePackets(t.Context(), frames[:])
	defer releaseDatagrams(frames[:n])
	if n != 2 || err != nil || len(received) != 2 || frames[0].packet.Sequence != 1 || frames[1].packet.Sequence != 3 ||
		frames[0].revision != before || frames[1].revision != before {
		t.Fatal("introduction lost bytes, repeated accounting or changed authority", n, err, received)
	}
}

func TestSharedStreamBoundedReadsPreservePrefixAndTerminalFailure(t *testing.T) {
	for _, failure := range []string{"replay", "tag", "length", "truncated", "joined"} {
		t.Run(failure, func(t *testing.T) {
			c, s, wire := readyStreamPair(t, nil)
			var batch []byte
			for i := range directBurst + 1 {
				batch = append(batch, wire(uint64(i+1))...)
			}
			bad := wire(directBurst + 2)
			want := tunnelv1.ErrPeerPacket
			switch failure {
			case "replay":
				bad = wire(1)
			case "tag":
				bad[len(bad)-1] ^= 1
			case "length":
				bad = []byte{0xff, 0xff}
			case "truncated":
				bad, s.end, want = bad[:1], io.EOF, io.ErrUnexpectedEOF
			case "joined":
				want = errors.Join(io.ErrClosedPipe, context.Canceled)
				bad, s.end = nil, want
			}
			s.reads = [][]byte{append(batch, bad...)}
			var frames [2 * directBurst]ForwardDatagram
			for _, count := range []int{directBurst, 1} {
				n, err := c.receivePackets(t.Context(), frames[:])
				if err != nil || n != count {
					t.Fatal("valid prefix lost or exceeded the frame budget", n, err)
				}
				releaseDatagrams(frames[:n])
			}
			if n, err := c.receivePackets(t.Context(), frames[:]); n != 0 || err != want {
				t.Fatal("lost malformed suffix or independent failure", n, err)
			}
		})
	}
}
