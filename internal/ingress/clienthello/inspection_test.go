package clienthello

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"syscall"
	"testing"
)

func TestFailedInspectionRetainsOnlyBoundedProgressAndPublicRandomHash(t *testing.T) {
	hello := buildClientHello(sni("never-log-private-host"))
	for i := 6; i < 38; i++ {
		hello[i] = byte(i)
	}
	wire := tlsRecords(hello, 17)
	for _, length := range []int{0, 2, 5, 22, 27, 48} {
		connection := &readFailureConn{Reader: io.MultiReader(bytes.NewReader(wire[:length]), failingReader{syscall.ECONNRESET})}
		_, err := InspectClientHello(connection)
		var inspection *ClientHelloError
		if !errors.As(err, &inspection) || !errors.Is(err, syscall.ECONNRESET) {
			t.Fatal("lost original reset", err)
		}
		value := inspection.Inspection()
		if value.Bytes != length || value.Records > 2 || value.Stage != "record_header" && value.Stage != "record_payload" {
			t.Fatal("incorrect partial inspection progress", value)
		}
		if length >= 48 {
			hash := sha256.Sum256(hello[6:38])
			if value.ClientHelloID != [16]byte(hash[:16]) {
				t.Fatal("partial hello lost public correlation")
			}
		} else if value.ClientHelloID != [16]byte{} {
			t.Fatal("inspection invented correlation before receiving the random")
		}
	}
}
