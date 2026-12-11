package targettransport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

type fuzzMySQLReader struct {
	*bytes.Reader
	size int
}

func (r fuzzMySQLReader) Read(p []byte) (int, error) {
	return r.Reader.Read(p[:min(len(p), r.size)])
}

func FuzzMySQLPackets(f *testing.F) {
	f.Add(testGreeting(), uint16(4096), uint8(1))
	f.Add([]byte{0, 0, 0, 2}, uint16(0), uint8(2))
	f.Add([]byte{255, 255, 255, 0}, uint16(4096), uint8(32))
	f.Fuzz(func(t *testing.T, wire []byte, rawLimit uint16, chunk uint8) {
		limit := int(rawLimit)
		for _, allowEmpty := range []bool{false, true} {
			reader := fuzzMySQLReader{bytes.NewReader(wire), int(chunk%32) + 1}
			packet, err := readMySQLPacket(reader, limit, allowEmpty)
			expected := len(wire) >= 4
			length := 0
			if expected {
				length = int(wire[0]) | int(wire[1])<<8 | int(wire[2])<<16
				expected = (length > 0 || allowEmpty) && length <= limit && len(wire) >= 4+length
			}
			if (err == nil) != expected {
				t.Fatal("packet acceptance disagrees with wire length and context", err)
			}
			if err != nil {
				if packet != nil {
					t.Fatal("failed packet read returned application bytes")
				}
				continue
			}
			if !bytes.Equal(packet, wire[:4+length]) || reader.Len() != len(wire)-len(packet) {
				t.Fatal("packet reader consumed following traffic")
			}
			request, err := MySQLSSLRequest(packet)
			if err == nil {
				if len(request) != 36 || request[0] != 32 || request[3] != 1 ||
					binary.LittleEndian.Uint32(request[4:])&(MySQLClientSSL|MySQLClientProtocol41) != MySQLClientSSL|MySQLClientProtocol41 {
					t.Fatal("accepted greeting lost mandatory TLS capabilities")
				}
			} else if !errors.Is(err, ErrDatabaseTLS) {
				t.Fatal("greeting failure lost its classification")
			}
		}
		_, _ = MySQLSSLRequest(wire)
	})
}
