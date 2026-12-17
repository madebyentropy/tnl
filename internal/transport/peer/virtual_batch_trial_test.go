//go:build tnlquicbatch

package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

func TestVirtualBatchAdmission(t *testing.T) {
	e := relaySelectionEndpoint(t, 0, time.Now(), RelayWSS)
	e.write.changed = make(chan struct{})
	p := e.paths[RelayA]
	defer releaseFrames(p.queue.frames)
	addr := e.RemoteAddr()
	data := bytes.Repeat([]byte{0x42}, 2037)
	for _, bad := range []struct {
		addr   net.Addr
		data   []byte
		stride uint16
	}{
		{e.LocalAddr(), data, 1000},
		{addr, nil, 1000},
		{addr, data, 0},
		{addr, data, 1201},
		{addr, data, 31},
	} {
		if n, err := e.writeVirtualBatch(bad.data, bad.addr, bad.stride); n != 0 || err != tunnelv1.ErrPeerPacket {
			t.Fatal("accepted invalid batch", n, err)
		}
	}
	if (NewSessionTransport(e).transport.WritePacketBatch != nil) != *virtualBatchTrial {
		t.Fatal("unexpected transport opt-in")
	}
	if err := e.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := e.writeVirtualBatch(data, addr, 1000); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || p.queue.count != 0 {
		t.Fatal("committed expired data", n, err, p.queue.count)
	}
	if err := e.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := e.writeVirtualBatch(data, addr, 1000); n != len(data) || err != nil || p.queue.count != 3 {
		t.Fatal("wrong virtual batch", n, err, p.queue.count)
	}
	clear(data)
	for i, size := range []int{1000, 1000, 37} {
		packet, err := tunnelv1.VerifyPeerPacketFrame(p.queue.frames[i].data, e.config.Key)
		if err != nil || packet.Sequence != uint64(i+1) || packet.Fragment != 0 || !bytes.Equal(packet.Payload, bytes.Repeat([]byte{0x42}, size)) {
			t.Fatal("lost packet boundary, proof or storage", i, err)
		}
	}
}

func TestVirtualBatchDeadlineAfterPrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := relaySelectionEndpoint(t, 1, time.Now(), RelayWSS)
		e.write.changed = make(chan struct{})
		p := e.paths[RelayB]
		defer releaseFrames(p.queue.frames)
		// before size discovery, four full packets fill the eight-frame
		// turn. expire the write while the sender still owns a short tail.
		const size = tunnelv1.MaxPeerPacketBytes
		const prefix = directBurst / 2 * size
		done := make(chan struct{})
		var n int
		var err error
		go func() {
			defer close(done)
			n, err = e.writeVirtualBatch(make([]byte, prefix+37), e.RemoteAddr(), size)
		}()
		synctest.Wait()
		if p.queue.count != directBurst {
			t.Fatal("did not pause after the fragmented prefix", p.queue.count)
		}
		if err := e.SetWriteDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		<-done
		if n != prefix || !errors.Is(err, os.ErrDeadlineExceeded) || p.queue.count != directBurst || e.paths[RelayA].queue.count != 0 {
			t.Fatal("retried prefix or committed expired tail", n, err)
		}
		for i, frame := range p.queue.frames[:directBurst] {
			packet, err := tunnelv1.VerifyPeerPacketFrame(frame.data, e.config.Key)
			if err != nil || packet.Path != RelayB || packet.Sequence != uint64(i/2+1) || packet.Fragment != uint8(i%2) || packet.Total != size {
				t.Fatal("wrong protected fragment", i, err)
			}
		}
	})
}

func countVirtualBatches(server *quic.Transport, grouped *atomic.Int64) {
	countTrackedBatches(server, grouped)
	write := server.WritePacketBatch
	server.WritePacketBatch = func(data []byte, addr net.Addr, stride uint16) (int, error) {
		if len(data) > int(stride) {
			grouped.Add(1)
		}
		return write(data, addr, stride)
	}
}

func TestVirtualBatchOneSided(t *testing.T) {
	if !*virtualBatchTrial {
		t.Skip("requires virtual QUIC batches")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionPacketPair(t, ctx)
	p.transports[0].transport.WritePacketBatch = nil
	server := p.transports[1].transport
	var grouped atomic.Int64
	countVirtualBatches(server, &grouped)
	connections := p.connect(t, ctx, 1)
	if connections[1].ConnectionState().GSO {
		t.Fatal("virtual endpoint advertised kernel segmentation")
	}
	a, err := p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	b, err := p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(b); err != nil || !bytes.Equal(got, []byte{42}) {
		t.Fatal("lost request or EOF", got, err)
	}
	want := bytes.Repeat([]byte("virtual"), 32<<10)
	if _, err := b.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := b.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(a); err != nil || !bytes.Equal(got, want) || grouped.Load() == 0 {
		t.Fatal("lost response, EOF or batch coverage", len(got), err, grouped.Load())
	}
}
