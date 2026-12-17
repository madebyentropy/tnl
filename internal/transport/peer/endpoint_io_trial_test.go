//go:build tnlquicbatch && tnlquicownership

package peer

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

func TestQUICEndpointPacketIO(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionPacketPair(t, ctx)
	want := *endpointIOTrial && *virtualBatchTrial && *packetHandoffTrial
	var reads, batches atomic.Int64
	for side, endpoint := range p.packets {
		// the endpoint owns the socket. QUIC must not touch its descriptor,
		// synthesize a UDP address or infer kernel segmentation from it.
		transport := NewSocketSessionTransport(endpoint, &Socket{})
		p.transports[side] = transport
		q := transport.transport
		if (q.WritePacketBatch != nil) != want || (q.ReadOwnedPackets != nil) != *packetHandoffTrial {
			t.Fatal("lost endpoint mode or enabled it with an incomplete adapter")
		}
		if !want {
			continue
		}
		if q.Conn != endpoint || transport.remote != endpoint.RemoteAddr() {
			t.Fatal("expected a logical packet connection")
		}
		if side == 0 {
			countVirtualBatches(q, &batches)
		} else {
			read := q.ReadOwnedPackets
			q.ReadOwnedPackets = func(dst []quic.OwnedPacket) (int, error) {
				n, err := read(dst)
				reads.Add(int64(n))
				return n, err
			}
		}
	}
	if !want {
		return
	}
	connections := p.connect(t, ctx, 1)
	for _, conn := range connections {
		if conn.ConnectionState().GSO {
			t.Fatal("logical endpoint claimed kernel segmentation")
		}
	}
	left, err := p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("endpoint"), 32<<10)
	if _, err := left.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := left.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	right, err := p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(right); err != nil || !bytes.Equal(got, data) || reads.Load() < 100 || batches.Load() == 0 {
		t.Fatal("lost packet I/O, stream bytes or EOF", reads.Load(), batches.Load(), len(got), err)
	}
	if err := right.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := left.Read(data); n != 0 || err != io.EOF {
		t.Fatal("missing reverse EOF", n, err)
	}
}
