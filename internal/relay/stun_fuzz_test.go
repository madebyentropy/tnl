package relay

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"net"
	"testing"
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
		// keep header and checksum valid so mutations reach attribute parsing.
		if len(request) >= 20 && len(request) <= stunRequestLimit-8 && len(request)%4 == 0 {
			packet := append(bytes.Clone(request), make([]byte, 8)...)
			binary.BigEndian.PutUint16(packet, 1)
			binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)-20))
			binary.BigEndian.PutUint32(packet[4:], stunCookie)
			at := len(packet) - 8
			binary.BigEndian.PutUint16(packet[at:], 0x8028)
			binary.BigEndian.PutUint16(packet[at+2:], 4)
			binary.BigEndian.PutUint32(packet[at+4:], crc32.ChecksumIEEE(packet[:at])^stunFingerprint)
			validSource := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 54321}
			if reply := stunBindingResponse(packet, validSource); reply != nil {
				assertSTUNTestResponse(t, packet, reply, validSource)
				packet[at+4] ^= 1
				if stunBindingResponse(packet, validSource) != nil {
					t.Fatal("invalid fingerprint was accepted")
				}
			}
		}
	})
}
