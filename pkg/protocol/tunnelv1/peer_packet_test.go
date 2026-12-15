package tunnelv1

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func TestPeerPacketGoldenAndBounds(t *testing.T) {
	p := PeerPacket{BindingGeneration: 1, Kind: PeerData, Path: 1, Sequence: 42, Total: 3, Payload: []byte("abc")}
	b, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	const golden = "0101000100000000000000002a0003000300000000000000016162630000000000000000000000000000000000000000000000000000000000000000"
	if hex.EncodeToString(b) != golden {
		t.Fatalf("packet wire changed: %x", b)
	}
	var stream bytes.Buffer
	if err := WritePeerFrame(&stream, b); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPeerFrame(&stream)
	if err != nil || !bytes.Equal(got, b) {
		t.Fatal("reliable carrier changed packet boundaries", err)
	}
	for _, mutate := range []func([]byte){
		func(b []byte) { b[0] = 2 },
		func(b []byte) { b[1] = 4 },
		func(b []byte) { b[2] = 2 },
		func(b []byte) { b[3] = 3 },
		func(b []byte) { b[4] = 2 },
		func(b []byte) { b[12] = 0 },
		func(b []byte) { b[14] = 4 },
		func(b []byte) { b[16] = 4 },
		func(b []byte) { b[24] = 0 },
	} {
		invalid := bytes.Clone(b)
		mutate(invalid)
		if _, err := ParsePeerPacket(invalid); !errors.Is(err, ErrPeerPacket) {
			t.Fatal("malformed packet accepted", err)
		}
	}
	for n := range len(b) {
		if _, err := ParsePeerPacket(b[:n]); !errors.Is(err, ErrPeerPacket) {
			t.Fatal("truncated packet accepted", n, err)
		}
	}
	for _, input := range [][]byte{{0xff, 0xff}, {0, 0}, {0, 49}} {
		if _, err := ReadPeerFrame(bytes.NewReader(input)); !errors.Is(err, ErrPeerPacket) {
			t.Fatal("invalid frame allocated or read its payload", err)
		}
	}
	large := PeerPacket{BindingGeneration: 1, Kind: PeerData, Sequence: 1, Total: MaxPeerPacketBytes, Payload: bytes.Repeat([]byte{1}, PeerFragmentBytes)}
	if b, err := large.MarshalBinary(); err != nil || len(b) != MaxPeerFrameBytes || len(b) > 1100 {
		t.Fatal("fragment cannot fit a minimum-size outer QUIC packet", len(b), err)
	}
	for _, input := range [][]byte{{0}, {0, byte(len(b))}} {
		if _, err := ReadPeerFrame(bytes.NewReader(input)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("frame prefix mistaken for a clean FIN", err)
		}
	}
}

func TestWritePeerFrameSubmitsLengthWithAuthenticatedBytes(t *testing.T) {
	packet := PeerPacket{BindingGeneration: 1, Kind: PeerData, Sequence: 1, Total: MaxPeerPacketBytes, Payload: bytes.Repeat([]byte{1}, PeerFragmentBytes)}
	frame, err := SignPeerPacketFrame(packet, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("packet", func(t *testing.T) {
		checkPeerFrameWrite(t, frame, WritePeerFrame)
	})
	t.Run("delivery", func(t *testing.T) {
		key := [32]byte{2}
		d := PeerDelivery{Pair: [16]byte{1}, Generation: packet.BindingGeneration}
		wire, err := d.Seal(PeerDeliveryStream, key, frame)
		if err != nil {
			t.Fatal(err)
		}
		write := func(w io.Writer, b []byte) error {
			return WritePeerDeliveryFrame(w, b, PeerDeliveryStream, key)
		}
		checkPeerFrameWrite(t, wire, write)
		auth := NewPeerDeliveryAuth(PeerDeliveryStream, key)
		var original bytes.Buffer
		if err := write(&original, wire); err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, original.Len())
		if sealed, err := auth.SealFrameTo(dst, d, frame); err != nil || !bytes.Equal(original.Bytes(), sealed) {
			t.Fatal("inline delivery changed the authenticated stream frame", err)
		}
		if sealed, err := auth.SealFrameTo(dst[:len(dst)-1], d, frame); err != io.ErrShortBuffer || sealed != nil {
			t.Fatal("returned a partial delivery", err)
		}
		if sealed, err := auth.SealFrameTo(dst, d, frame[:len(frame)-1]); err != ErrPeerPacket || sealed != nil {
			t.Fatal("sealed a malformed frame", err)
		}
		wire[len(wire)-1] ^= 1
		w := &failingWriter{}
		if err := write(w, wire); !errors.Is(err, ErrPeerPacket) || w.call != 0 {
			t.Fatal("submitted a delivery with an invalid tag", w.call, err)
		}
	})
}

func checkPeerFrameWrite(t *testing.T, frame []byte, write func(io.Writer, []byte) error) {
	t.Helper()
	// each carrier write can cost a separate TLS record. a partial write
	// must never cause a second submission of the frame or its suffix.
	w := &failingWriter{}
	if err := write(w, frame); err != nil || w.call != 1 || w.consumed != 2+len(frame) {
		t.Fatalf("frame: writes=%d bytes=%d err=%v", w.call, w.consumed, err)
	}
	w = &failingWriter{failAt: 1, short: true}
	if err := write(w, frame); !errors.Is(err, io.ErrShortWrite) || w.call != 1 || w.consumed != 1+len(frame) {
		t.Fatalf("short frame: writes=%d bytes=%d err=%v", w.call, w.consumed, err)
	}
	failure := errors.New("carrier write failed")
	w = &failingWriter{failAt: 1, failure: failure}
	if err := write(w, frame); !errors.Is(err, failure) || w.call != 1 {
		t.Fatalf("failed frame: writes=%d err=%v", w.call, err)
	}
	w = &failingWriter{}
	if err := write(w, frame[:len(frame)-1]); !errors.Is(err, ErrPeerPacket) || w.call != 0 {
		t.Fatalf("invalid frame: writes=%d err=%v", w.call, err)
	}
}

func BenchmarkWritePeerDeliveryFrame(b *testing.B) {
	packet := PeerPacket{BindingGeneration: 1, Kind: PeerData, Sequence: 1, Total: MaxPeerPacketBytes, Payload: make([]byte, PeerFragmentBytes)}
	frame, err := SignPeerPacketFrame(packet, [32]byte{1})
	if err != nil {
		b.Fatal(err)
	}
	key := [32]byte{2}
	d := PeerDelivery{Pair: [16]byte{1}, Generation: packet.BindingGeneration}
	wire, err := d.Seal(PeerDeliveryStream, key, frame)
	if err != nil {
		b.Fatal(err)
	}
	w := &failingWriter{}
	b.ReportAllocs()
	for b.Loop() {
		if err := WritePeerDeliveryFrame(w, wire, PeerDeliveryStream, key); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(w.call)/float64(b.N), "writes/op")
}

func FuzzPeerPackets(f *testing.F) {
	b, _ := (PeerPacket{BindingGeneration: 1, Kind: PeerData, Sequence: 1, Total: 1, Payload: []byte{1}}).MarshalBinary()
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePeerPacket(b)
		if err != nil {
			return
		}
		encoded, err := p.MarshalBinary()
		if err != nil || !bytes.Equal(b, encoded) {
			t.Fatal("packet is not canonical", err)
		}
	})
}
