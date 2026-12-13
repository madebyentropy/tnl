package relay

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"net"
	"testing"

	"github.com/pion/stun/v4"
)

func FuzzSTUNBindingResponse(f *testing.F) {
	f.Add(stunTestRequest(), "192.0.2.1", 54321, "")
	f.Add(stunTestRequest(), "2001:db8::1", 1, "")
	f.Add([]byte{}, "", 0, "en0")
	f.Fuzz(func(t *testing.T, request []byte, address string, port int, zone string) {
		source := &net.UDPAddr{IP: net.ParseIP(address), Port: port, Zone: zone}
		before := bytes.Clone(request)
		response := stunBindingResponse(request, source)
		if !bytes.Equal(before, request) {
			t.Fatal("discovery mutated its request")
		}
		if response != nil {
			assertSTUNTestResponse(t, request, response, source)
			if len(request) > stunRequestLimit || port < 1 || port > 65535 || zone != "" {
				t.Fatal("invalid source or unbounded request received a response")
			}
		}
		// build a valid padding attribute before the fingerprint. copying arbitrary
		// attributes can make the appended bytes part of a padded attribute value.
		if len(request) >= 20 && len(request) <= stunRequestLimit-8 && len(request)%4 == 0 {
			packet := make([]byte, max(64, len(request)+8))
			copy(packet[8:20], request[8:20])
			binary.BigEndian.PutUint16(packet[20:], 0x0026)
			binary.BigEndian.PutUint16(packet[22:], uint16(len(packet)-32))
			copy(packet[24:len(packet)-8], request[20:])
			binary.BigEndian.PutUint16(packet, 1)
			binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)-20))
			binary.BigEndian.PutUint32(packet[4:], stunCookie)
			at := len(packet) - 8
			binary.BigEndian.PutUint16(packet[at:], 0x8028)
			binary.BigEndian.PutUint16(packet[at+2:], 4)
			binary.BigEndian.PutUint32(packet[at+4:], crc32.ChecksumIEEE(packet[:at])^stunFingerprint)
			var decoded stun.Message
			if err := stun.Decode(packet, &decoded); err != nil {
				t.Fatalf("decode fingerprint fixture: %v", err)
			}
			if !decoded.Contains(stun.AttrFingerprint) {
				t.Fatal("fingerprint fixture has no fingerprint attribute")
			}
			if err := stun.Fingerprint.Check(&decoded); err != nil {
				t.Fatalf("fingerprint fixture has invalid checksum: %v", err)
			}
			validSource := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 54321}
			reply := stunBindingResponse(packet, validSource)
			if reply == nil {
				t.Fatal("valid fingerprint fixture was rejected")
			}
			assertSTUNTestResponse(t, packet, reply, validSource)
			packet[at+4] ^= 1
			if err := stun.Decode(packet, &decoded); err != nil {
				t.Fatalf("decode corrupted fingerprint fixture: %v", err)
			}
			if !decoded.Contains(stun.AttrFingerprint) || stun.Fingerprint.Check(&decoded) == nil {
				t.Fatal("corruption did not invalidate the decoded fingerprint")
			}
			if stunBindingResponse(packet, validSource) != nil {
				t.Fatal("invalid fingerprint was accepted")
			}
		}
	})
}
