//go:build tnlquicbatch && tnlquicfeedback && (!js || !wasm)

package peer

import (
	"io"
	"net"
	"testing"

	quic "github.com/quic-go/quic-go"
)

func TestPacketWriterDirectCompletion(t *testing.T) {
	var r [2]quic.PacketSubmission
	for i := range r {
		r[i].Start(quic.PacketPath{Slot: Direct, Revision: 4}, 1)
	}
	b := iceWriteBurst{requests: make([]iceSocketWrite, 2)}
	for i := range b.requests {
		b.requests[i].data = make([]byte, 112)
		b.requests[i].buffer = &deliveryDatagram{submission: frameSubmission{&r[i], 64}}
	}
	b.finish(0, iceSocketWriteResult{n: 112, err: net.ErrClosed})
	b.finish(1, iceSocketWriteResult{n: 93, err: io.ErrShortWrite})
	for i, want := range []uint32{64, 0} {
		path, got, at := r[i].Result()
		if got != want || at.IsZero() || path.Slot != Direct || path.Revision != 4 {
			t.Fatal(i, got, at, path)
		}
	}
}
