package tunnelv1

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestPeerPacketAuthenticationPreservesCanonicalBytes(t *testing.T) {
	// the unsigned fixture is independent of the encoder. retain the domain,
	// field order and tag bytes when changing allocation or hashing mechanics.
	unsigned, err := hex.DecodeString("0101000100000000000000002a000300030000000000000001616263")
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{7}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("connector_peer\x00"))
	_, _ = mac.Write(unsigned)
	expected := append(bytes.Clone(unsigned), mac.Sum(nil)...)
	packet := PeerPacket{BindingGeneration: 1, Kind: PeerData, Path: 1, Sequence: 42, Total: 3, Payload: []byte("abc"), MAC: [32]byte{9}}
	signed, err := SignPeerPacketFrame(packet, key)
	if err != nil || !bytes.Equal(signed, expected) {
		t.Fatalf("changed canonical packet or retained the supplied MAC: %x, %v", signed, err)
	}
	verified, err := VerifyPeerPacketFrame(expected, key)
	if err != nil || verified.Sequence != packet.Sequence || !bytes.Equal(verified.Payload, packet.Payload) ||
		!bytes.Equal(verified.MAC[:], expected[len(expected)-sha256.Size:]) || !bytes.Equal(signed, expected) {
		t.Fatal("verification changed the input or parsed fields", verified, err)
	}
	for index := range expected {
		forged := bytes.Clone(expected)
		forged[index] ^= 1
		before := bytes.Clone(forged)
		if _, err := VerifyPeerPacketFrame(forged, key); !errors.Is(err, ErrPeerPacket) || !bytes.Equal(forged, before) {
			t.Fatal("accepted or changed a forged packet", index, err)
		}
	}
	for _, wrong := range [][32]byte{{}, {8}} {
		if _, err := VerifyPeerPacketFrame(expected, wrong); !errors.Is(err, ErrPeerPacket) {
			t.Fatal("accepted another or missing key", err)
		}
	}
}

func TestPeerAuthenticationConcurrentReuse(t *testing.T) {
	packetKey, directKey, deliveryKey := [32]byte{1}, [32]byte{2}, [32]byte{3}
	packets := NewPeerPacketAuth(packetKey)
	direct := NewConnectorPeerDirectAuth(directKey)
	delivery := NewPeerDeliveryAuth(PeerDeliveryDatagram, deliveryKey)
	var workers sync.WaitGroup
	for i := range 32 {
		workers.Go(func() {
			size := 1 + (i*47)%PeerFragmentBytes
			p := PeerPacket{BindingGeneration: 1, Kind: PeerData, Path: 2, Sequence: uint64(i + 1), Total: uint16(size), Payload: bytes.Repeat([]byte{byte(i)}, size)}
			frame, err := packets.Sign(p)
			if err != nil {
				t.Error(err)
				return
			}
			want, err := SignPeerPacketFrame(p, packetKey)
			if err != nil || !bytes.Equal(frame, want) {
				t.Error("reused signer changed the packet")
			}
			if got, err := packets.Verify(frame); err != nil || !bytes.Equal(got.Payload, p.Payload) {
				t.Error("reused verifier rejected the packet")
			}
			attempt := ConnectorPeerDirect{Generation: 1, Attempt: uint64(i + 1)}
			wire, err := direct.Seal(attempt, frame)
			if err != nil {
				t.Error(err)
				return
			}
			if got, inner, err := direct.Open(wire); err != nil || got != attempt || !bytes.Equal(inner, frame) {
				t.Error("reused attempt authentication changed the frame")
			}
			d := PeerDelivery{Pair: [16]byte{1}, Generation: 1}
			wire, err = delivery.Seal(d, frame)
			if err != nil {
				t.Error(err)
				return
			}
			if got, inner, err := delivery.Open(wire); err != nil || got != d || !bytes.Equal(inner, frame) {
				t.Error("reused delivery authentication changed the frame")
			}
			wire[len(wire)-1] ^= 1
			if _, _, err := delivery.Open(wire); !errors.Is(err, ErrPeerPacket) {
				t.Error("reused delivery verifier accepted a forged tag")
			}
		})
	}
	workers.Wait()
}

func BenchmarkPeerPacketAuthentication(b *testing.B) {
	key := [32]byte{1}
	for _, size := range []int{16, 256, PeerFragmentBytes} {
		packet := PeerPacket{BindingGeneration: 1, Kind: PeerData, Sequence: 1, Total: uint16(size), Payload: bytes.Repeat([]byte{7}, size)}
		frame, err := SignPeerPacketFrame(packet, key)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("sign/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				if _, err := SignPeerPacketFrame(packet, key); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("verify/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				if _, err := VerifyPeerPacketFrame(frame, key); err != nil {
					b.Fatal(err)
				}
			}
		})
		auth := NewPeerPacketAuth(key)
		b.Run(fmt.Sprintf("reuse/sign/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				if _, err := auth.Sign(packet); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("reuse/verify/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				if _, err := auth.Verify(frame); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
