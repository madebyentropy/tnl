package tunnelv1

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"
)

const connectorPeerDirectTestDomain = "tnl connector direct packet v1\x00"

func connectorPeerDirectFixture(t testing.TB) (ConnectorPeerDirect, [32]byte, []byte, []byte) {
	t.Helper()
	// the peer_packet_test.go golden with only its path byte changed to 2.
	const inner = "0101000100000000000000002a0003000300000000000000016162630000000000000000000000000000000000000000000000000000000000000000"
	frame, err := hex.DecodeString(inner)
	if err != nil {
		t.Fatal("could not decode fixed inner fixture")
	}
	frame[3] = 2
	// calculated independently with Python struct.pack('>BQQ') and HMAC-SHA256.
	golden, err := hex.DecodeString(strings.TrimSpace(string(readFixture(t, "connector-peer-direct.packet.hex"))))
	if err != nil {
		t.Fatal("could not decode direct packet golden")
	}
	return ConnectorPeerDirect{Generation: 1, Attempt: 0x0102030405060708}, [32]byte{3}, frame, golden
}

// sign test-authored bytes without calling the production envelope encoder.
func signConnectorPeerDirectFixture(body []byte, key [32]byte, domain string) []byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write(body)
	return append(bytes.Clone(body), mac.Sum(nil)...)
}

func assertInvalidConnectorPeerDirect(t testing.TB, packet []byte, key [32]byte) {
	t.Helper()
	d, frame, err := OpenConnectorPeerDirect(packet, key)
	if !errors.Is(err, ErrPeerPacket) || d != (ConnectorPeerDirect{}) || frame != nil {
		t.Fatal("invalid direct packet returned data or lost its protocol error")
	}
}

func TestConnectorPeerDirectGoldenAndAuthentication(t *testing.T) {
	d, key, frame, golden := connectorPeerDirectFixture(t)
	packet, err := d.Seal(frame, key)
	if err != nil || !bytes.Equal(packet, golden) {
		t.Fatal("direct packet does not match the independent binary golden")
	}
	got, inner, err := OpenConnectorPeerDirect(golden, key)
	if err != nil || got != d || !bytes.Equal(inner, frame) {
		t.Fatal("direct packet golden did not preserve its counters and inner frame")
	}
	for i := range golden {
		tampered := bytes.Clone(golden)
		tampered[i] ^= 1
		assertInvalidConnectorPeerDirect(t, tampered, key)
	}
	for length := range len(golden) {
		assertInvalidConnectorPeerDirect(t, golden[:length], key)
	}
	assertInvalidConnectorPeerDirect(t, append(bytes.Clone(golden), 0), key)
	assertInvalidConnectorPeerDirect(t, golden, [32]byte{})
	assertInvalidConnectorPeerDirect(t, golden, [32]byte{4})
	for _, domain := range []string{
		"", "connector_peer\x00", "tnl-peer-delivery-v1\x00\x01", "tnl connector direct packet v1",
	} {
		forged := signConnectorPeerDirectFixture(golden[:len(golden)-32], key, domain)
		assertInvalidConnectorPeerDirect(t, forged, key)
	}
}

func TestWholeDirectPacketRequiresBothAuthenticatorsAndKeepsLegacyBounds(t *testing.T) {
	d, key, small, golden := connectorPeerDirectFixture(t)
	outer := NewConnectorPeerDirectAuth(key).WithWholeDirect()
	inner := NewPeerPacketAuth([32]byte{9}).WithWholeDirect()
	if b, err := outer.Seal(d, small); err != nil || !bytes.Equal(b, golden) {
		t.Fatal("whole packet support changed legacy bytes", err)
	}
	for _, kind := range []PeerPacketKind{PeerData, PeerProbe, PeerProbeReply} {
		p := PeerPacket{Kind: kind, Sequence: 42, Path: 2, BindingGeneration: 1, Total: 1200, Payload: bytes.Repeat([]byte{7}, 1200)}
		frame, err := inner.Sign(p)
		if err != nil {
			t.Fatal(err)
		}
		b, header, err := outer.SealPacketTo(nil, d, frame)
		if err != nil || len(b) != 1306 || header.Payload != nil || header.Sequence != p.Sequence || header.Kind != kind {
			t.Fatal("wrong whole packet size", len(b), err)
		}
		if verified, err := outer.Verify(b, d, p.Sender, inner); err != nil || !bytes.Equal(verified, frame) {
			t.Fatal("whole packet failed joint verification", err)
		}
		if _, err := outer.Verify(b, d, 1-p.Sender, inner); err == nil {
			t.Fatal("accepted the wrong sender")
		}
		if _, err := outer.Verify(b, d, p.Sender, NewPeerPacketAuth([32]byte{9}).WithWholeRelay()); err == nil {
			t.Fatal("the attempt key bypassed the inner direct size restriction")
		}
		got, unpacked, err := outer.Open(b)
		packet, verifyErr := inner.Verify(unpacked)
		if err != nil || got != d || verifyErr != nil || packet.Kind != kind || !bytes.Equal(packet.Payload, p.Payload) {
			t.Fatal("whole packet failed verification", err, verifyErr)
		}
		assertInvalidConnectorPeerDirect(t, b, key)
		if _, err := ParsePeerPacket(frame); err == nil {
			t.Fatal("legacy peer decoder accepted extended packet")
		}
		if _, err := (PeerDelivery{Pair: [16]byte{1}, Generation: 1}).Seal(PeerDeliveryDatagram, key, frame); err == nil {
			t.Fatal("extended packet escaped onto a relay")
		}
		b[len(b)-1] ^= 1
		if _, _, err := outer.Open(b); err == nil {
			t.Fatal("accepted a forged attempt tag")
		}
		frame[len(frame)-1] ^= 1
		if _, err := inner.Verify(frame); err == nil {
			t.Fatal("accepted a forged session tag")
		}
		forged, err := outer.Seal(d, frame)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := outer.Verify(forged, d, p.Sender, inner); err == nil {
			t.Fatal("a valid attempt tag bypassed the endpoint MAC")
		}
		for _, change := range []func(*PeerPacket){
			func(p *PeerPacket) { p.Path = 0 },
			func(p *PeerPacket) { p.Fragment = 1 },
			func(p *PeerPacket) { p.Total-- },
			func(p *PeerPacket) { p.Total++; p.Payload = append(p.Payload, 0) },
			func(p *PeerPacket) { p.Kind = PeerProbe; p.Total--; p.Payload = p.Payload[:p.Total] },
		} {
			invalid := p
			change(&invalid)
			if _, err := inner.Sign(invalid); err == nil {
				t.Fatal("accepted invalid whole packet")
			}
		}
	}
}

func TestDirectBuffersCanAlternateWholePacketsAndShortFrames(t *testing.T) {
	d, key, _, _ := connectorPeerDirectFixture(t)
	outer := NewConnectorPeerDirectAuth(key).WithWholeDirect()
	inner := NewPeerPacketAuth([32]byte{4}).WithWholeDirect()
	var in, out [MaxWholeDirectBytes]byte
	for i, size := range []int{1200, 1, 1000, 1001, 1199, 16} {
		payload := bytes.Repeat([]byte{byte(i + 1)}, size)
		p := PeerPacket{Path: 2, Sequence: uint64(i + 1), Kind: PeerData, BindingGeneration: d.Generation, Total: uint16(size), Payload: payload}
		frame, err := inner.SignTo(in[:0], p)
		if err != nil || &frame[0] != &in[0] || len(frame) != cap(frame) {
			t.Fatal("wrong frame storage or exposed tail", err)
		}
		b, err := outer.SealTo(out[:0], d, frame)
		if err != nil || &b[0] != &out[0] || len(b) != cap(b) {
			t.Fatal("wrong envelope storage or exposed tail", err)
		}
		clear(in[:])
		_, got, err := outer.Open(b)
		packet, verifyErr := inner.Verify(got)
		if err != nil || verifyErr != nil || !bytes.Equal(packet.Payload, payload) {
			t.Fatal("reused packet changed bytes", err, verifyErr)
		}
	}
}

func TestConnectorPeerDirectRejectsAuthenticatedInvalidFields(t *testing.T) {
	_, key, _, golden := connectorPeerDirectFixture(t)
	for _, test := range []struct {
		name   string
		change func([]byte)
	}{
		{"version", func(b []byte) { b[0] = 2 }},
		{"zero generation", func(b []byte) { binary.BigEndian.PutUint64(b[1:9], 0) }},
		{"zero attempt", func(b []byte) { binary.BigEndian.PutUint64(b[9:17], 0) }},
		{"generation mismatch", func(b []byte) { binary.BigEndian.PutUint64(b[1:9], 2) }},
		{"first relay path", func(b []byte) { b[17+3] = 0 }},
		{"second relay path", func(b []byte) { b[17+3] = 1 }},
		{"invalid inner frame", func(b []byte) { b[17] = 2 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := bytes.Clone(golden[:len(golden)-32])
			test.change(body)
			// a correct outer tag must not bypass structural or binding checks.
			assertInvalidConnectorPeerDirect(t, signConnectorPeerDirectFixture(body, key, connectorPeerDirectTestDomain), key)
		})
	}
}

func TestConnectorPeerDirectSealValidationAndAttemptBinding(t *testing.T) {
	d, key, frame, golden := connectorPeerDirectFixture(t)
	for _, test := range []struct {
		name string
		d    ConnectorPeerDirect
		key  [32]byte
	}{
		{"zero generation", ConnectorPeerDirect{Attempt: d.Attempt}, key},
		{"zero attempt", ConnectorPeerDirect{Generation: d.Generation}, key},
		{"wrong generation", ConnectorPeerDirect{Generation: 2, Attempt: d.Attempt}, key},
		{"zero key", d, [32]byte{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if packet, err := test.d.Seal(frame, test.key); !errors.Is(err, ErrPeerPacket) || packet != nil {
				t.Fatal("invalid direct binding produced a packet")
			}
		})
	}
	for _, path := range []byte{0, 1} {
		relayFrame := bytes.Clone(frame)
		relayFrame[3] = path
		if packet, err := d.Seal(relayFrame, key); !errors.Is(err, ErrPeerPacket) || packet != nil {
			t.Fatal("relay frame acquired a direct envelope")
		}
	}
	for _, invalid := range [][]byte{nil, frame[:len(frame)-1], make([]byte, MaxPeerFrameBytes+1)} {
		if packet, err := d.Seal(invalid, key); !errors.Is(err, ErrPeerPacket) || packet != nil {
			t.Fatal("malformed inner frame acquired a direct envelope")
		}
	}
	next := d
	next.Attempt++
	packet, err := next.Seal(frame, key)
	if err != nil || bytes.Equal(packet, golden) || bytes.Equal(packet[len(packet)-32:], golden[len(golden)-32:]) {
		t.Fatal("new attempt did not change the authenticated packet")
	}
	got, inner, err := OpenConnectorPeerDirect(packet, key)
	// callers compare these authenticated counters with the active attempt.
	if err != nil || got != next || !bytes.Equal(inner, frame) {
		t.Fatal("new attempt was not returned with its authenticated frame")
	}
}

func TestConnectorPeerDirectBounds(t *testing.T) {
	if ConnectorPeerDirectHeaderBytes != 17 || ConnectorPeerDirectTagBytes != 32 || MaxConnectorPeerDirectBytes != 1106 {
		t.Fatal("direct packet wire bounds changed")
	}
	for _, test := range []struct {
		generation, attempt uint64
		payload             int
	}{
		{1, 1, 1}, {math.MaxUint64, math.MaxUint64, 1000},
	} {
		d := ConnectorPeerDirect{Generation: test.generation, Attempt: test.attempt}
		frame, err := (PeerPacket{BindingGeneration: d.Generation, Kind: PeerData, Path: 2, Sequence: 42,
			Total: uint16(test.payload), Payload: bytes.Repeat([]byte{1}, test.payload)}).MarshalBinary()
		if err != nil {
			t.Fatal("could not build bounded inner frame")
		}
		key := [32]byte{3}
		packet, err := d.Seal(frame, key)
		if err != nil || len(packet) != 17+57+test.payload+32 || len(packet) > 1200 {
			t.Fatal("direct envelope did not preserve its exact packet bound")
		}
		got, inner, err := OpenConnectorPeerDirect(packet, key)
		if err != nil || got != d || !bytes.Equal(inner, frame) {
			t.Fatal("bounded direct envelope did not round trip")
		}
		if test.payload == 1000 {
			// keep a correct outer tag when crossing either frame-size boundary.
			body := packet[:len(packet)-32]
			assertInvalidConnectorPeerDirect(t, signConnectorPeerDirectFixture(append(bytes.Clone(body), 0), key, connectorPeerDirectTestDomain), key)
			assertInvalidConnectorPeerDirect(t, signConnectorPeerDirectFixture(body[:17+57], key, connectorPeerDirectTestDomain), key)
		}
	}
}

func FuzzConnectorPeerDirect(f *testing.F) {
	_, key, _, golden := connectorPeerDirectFixture(f)
	f.Add(golden)
	f.Add(golden[:len(golden)-32])
	f.Add([]byte{})
	f.Add(make([]byte, MaxConnectorPeerDirectBytes+1))
	f.Fuzz(func(t *testing.T, input []byte) {
		packets := [][]byte{input}
		if len(input) <= MaxConnectorPeerDirectBytes-32 {
			// authenticating fuzzed bytes exercises checks behind the HMAC fence.
			packets = append(packets, signConnectorPeerDirectFixture(input, key, connectorPeerDirectTestDomain))
		}
		for _, packet := range packets {
			d, frame, err := OpenConnectorPeerDirect(packet, key)
			if err != nil {
				if !errors.Is(err, ErrPeerPacket) || d != (ConnectorPeerDirect{}) || frame != nil {
					t.Fatal("failed direct decode returned data or lost its protocol error")
				}
				continue
			}
			if len(packet) <= 17+57+32 || len(packet) > 1106 || d.Generation == 0 || d.Attempt == 0 {
				t.Fatal("accepted direct packet violated wire bounds")
			}
			inner, err := ParsePeerPacket(frame)
			if err != nil || inner.BindingGeneration != d.Generation || inner.Path != 2 {
				t.Fatal("accepted direct packet lost its generation or path binding")
			}
			encoded, err := d.Seal(frame, key)
			if err != nil || !bytes.Equal(encoded, packet) {
				t.Fatal("accepted direct packet was not canonical")
			}
		}
	})
}
