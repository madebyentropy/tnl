package tunnelv1

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestServicePeerReadyMarker(t *testing.T) {
	var out bytes.Buffer
	if err := WriteServicePeerReady(&out); err != nil || !bytes.Equal(out.Bytes(), []byte{1}) {
		t.Fatal("ready marker", err)
	}
	if err := ReadServicePeerReady(&out); err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{nil, {0}, {2}} {
		if err := ReadServicePeerReady(bytes.NewReader(wire)); err == nil {
			t.Fatal("invalid ready marker was accepted")
		}
	}
	cause := errors.New("write failed")
	if err := WriteServicePeerReady(&failingWriter{failAt: 1, failure: cause}); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	if err := WriteServicePeerReady(&failingWriter{failAt: 1, short: true}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}
