package tunnelv1

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	}
}
