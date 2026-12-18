package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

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

func TestSharedStreamReusesOnlyMatchingVerifiedDelivery(t *testing.T) {
	input, read, wire := readyStreamPair(t, nil)
	read.reads = [][]byte{bytes.Join([][]byte{wire(1), wire(2)}, nil)}
	var frames [2]ForwardDatagram
	n, err := input.receivePackets(t.Context(), frames[:])
	if err != nil || n != len(frames) {
		t.Fatal(n, err)
	}
	defer releaseDatagrams(frames[:])
	dst := input.pair.binding
	dst.Role = 1 - dst.Role
	first := &frames[0]
	if !first.matchesStream(dst, first.Data) || first.matches(dst, first.Data) ||
		first.matchesStream(dst, bytes.Clone(first.Data)) || first.matchesStream(dst, first.Data[1:]) {
		t.Fatal("delivery proof escaped its owned stream record")
	}
	for _, change := range []string{"pair", "generation", "mode", "key", "role", "slot"} {
		other := dst
		switch change {
		case "pair":
			other.Delivery.Pair[0]++
		case "generation":
			other.Delivery.Generation++
		case "mode":
			other.service = true
		case "key":
			other.Key[0] ^= 1
		case "role":
			other.Role = 1 - other.Role
		case "slot":
			other.Path = RelayB
		}
		if first.matchesStream(other, first.Data) {
			t.Fatal("reused envelope across", change)
		}
		if change == "pair" || change == "key" {
			p := StreamPair{binding: other, auth: tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, other.Key)}
			var buf streamBurst
			n, err := p.frameTo(buf[:], queuedFrame{data: first.Data, envelope: first})
			d, data, verifyErr := p.auth.ReadFrame(bytes.NewReader(buf[:n]))
			if err != nil || verifyErr != nil || d != other.Delivery || !bytes.Equal(data, first.Data) || bytes.Equal(buf[:n], first.wire) {
				t.Fatal(change, "did not create the destination proof", err, verifyErr)
			}
		}
	}
	// no destination signer: success requires the verified envelope.
	out, physical, _ := readyStreamPair(t, nil)
	out.pair.binding = dst
	out.pair.auth = tunnelv1.PeerDeliveryAuth{}
	w := &recordedFrameWrites{Conn: physical}
	out.Conn = w
	carrier := out.pair.Carrier(false)
	carrier.live = out
	close(carrier.ready)
	if err := carrier.SendPacketsBefore(t.Context(), frames[:], time.Time{}, nil); err != nil ||
		len(w.writes) != 1 || !bytes.Equal(w.writes[0], bytes.Join([][]byte{wire(1), wire(2)}, nil)) {
		t.Fatal("matching stream records were resealed, reordered or split", err)
	}
}

func TestSharedStreamRechecksSourceAfterWriterWait(t *testing.T) {
	for _, change := range []string{"remove", "replace", "revoke"} {
		t.Run(change, func(t *testing.T) {
			input, read, wire := readyStreamPair(t, nil)
			read.reads = [][]byte{wire(1)}
			var frames [1]ForwardDatagram
			if n, err := input.receivePackets(t.Context(), frames[:]); err != nil || n != 1 {
				t.Fatal(n, err)
			}
			defer releaseDatagrams(frames[:])
			out, physical, _ := readyStreamPair(t, nil)
			out.pair.binding = input.pair.binding
			out.pair.binding.Role = 0
			w := &streamDeadlineHook{limitedStreamWrite: &limitedStreamWrite{Conn: physical, limit: 4096}}
			out.Conn = w
			w.installed = func() {
				switch change {
				case "remove":
					input.pair.active = nil
				case "replace":
					input.pair.owner.pairs[input.pair.binding.Delivery.Pair] = &StreamPair{binding: input.pair.binding}
				case "revoke":
					input.pair.binding.AdmitPacket = func(tunnelv1.PeerPacket) bool { return false }
				}
			}
			n, err := out.sendPackets(t.Context(), []queuedFrame{{data: frames[0].Data, envelope: &frames[0]}}, endpointWrite{})
			if err != ErrFrameDropped || n != 0 || w.calls != 0 {
				t.Fatal("stale source reached the destination", n, err)
			}
		})
	}
}
