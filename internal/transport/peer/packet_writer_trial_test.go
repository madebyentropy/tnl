//go:build tnlquicbatch && tnlquicfeedback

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

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

func countTrackedBatches(server *quic.Transport, grouped *atomic.Int64) {
	w := server.PacketWriter
	if w == nil || w.Submit == nil {
		return
	}
	write := w.Submit
	w.Submit = func(data []byte, addr net.Addr, stride uint16, receipts []quic.PacketSubmission) (int, error) {
		if len(receipts) > 1 {
			grouped.Add(1)
		}
		return write(data, addr, stride, receipts)
	}
}

func TestPacketWriterSpace(t *testing.T) {
	for _, change := range []string{"dequeue", "retire", "suspend", "deadline", "cancel", "timeout"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := relaySelectionEndpoint(t, 0, time.Now(), RelayWSS)
				e.ctx, e.cancel = context.WithCancel(t.Context())
				defer e.cancel()
				e.write.changed = make(chan struct{})
				p := e.paths[e.ActivePath()]
				defer releaseFrames(p.queue.frames)
				if e.writerBlocked(e.RemoteAddr()) != nil {
					t.Fatal("empty queue blocked")
				}
				p.queue.publish(make([]queuedFrame, packetQueue))
				ready := e.writerBlocked(e.RemoteAddr())
				if ready == nil {
					t.Fatal("missed saturated queue")
				}
				var receipt [1]quic.PacketSubmission
				var n int
				var err error
				done := make(chan struct{})
				go func() {
					defer close(done)
					n, err = e.writeBatch([]byte{42}, 1, packetWrite{ready: true, receipts: receipt[:]})
				}()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("writer dropped before the queue changed")
				default:
				}
				var want error
				switch change {
				case "dequeue":
					<-p.queue.ready
					e.mu.Lock()
					clear(p.takeLocked(1))
					e.mu.Unlock()
				case "retire":
					if err := p.revision.slot.Install(nil); err != nil {
						t.Fatal(err)
					}
					e.ActivePath()
				case "suspend":
					e.SuspendBinding()
				case "deadline":
					_ = e.SetWriteDeadline(time.Now())
					want = os.ErrDeadlineExceeded
				case "cancel":
					e.cancel()
					want = net.ErrClosed
				}
				<-done
				if !errors.Is(err, want) || (n == 1) != (want == nil) {
					t.Fatal(n, err)
				}
				if change != "cancel" && change != "timeout" {
					select {
					case <-ready:
					default:
						t.Fatal("lost readiness notification")
					}
				}
				_, sent, at := receipt[0].Result()
				if sent != 0 || at.IsZero() != (change == "dequeue") || (p.stats.QueueDrops == 1) != (change == "timeout") {
					t.Fatal("wrong physical result or queue drop", sent, at, p.stats)
				}
			})
		})
	}
}

func TestPacketWriterFragmentAndTail(t *testing.T) {
	e := relaySelectionEndpoint(t, 0, time.Now(), RelayWSS)
	p := e.paths[e.ActivePath()]
	e.bindingEpoch = 17
	var r [2]quic.PacketSubmission
	data := make([]byte, 1237)
	if n, err := e.submitBatch(data, e.RemoteAddr(), 1200, r[:]); n != len(data) || err != nil {
		t.Fatal(n, err)
	}
	first, second, tail := p.queue.pop(), p.queue.pop(), p.queue.pop()
	first.buffer.submitted()
	first.buffer.release()
	if _, _, at := r[0].Result(); !at.IsZero() {
		t.Fatal("first fragment completed the packet")
	}
	if err := p.revision.slot.Install(nil); err != nil {
		t.Fatal(err)
	}
	second.buffer.release()
	tail.buffer.submitted()
	tail.buffer.release()
	for i, want := range []uint32{1000, 37} {
		path, sent, at := r[i].Result()
		if path != (quic.PacketPath{Slot: RelayA, Revision: first.revision.revision, Epoch: 17}) || sent != want || at.IsZero() {
			t.Fatal("wrong fragment accounting or changed installation", path, sent, at)
		}
	}
}

func (w *limitedStreamWrite) WriteRecords(p []byte, records []muxsession.RecordSubmission) (int, error) {
	n, err := w.Write(p)
	for _, r := range records {
		if r.End <= uint64(n) {
			r.Receipt.Finish(r.Bytes)
		} else {
			r.Receipt.Finish(0)
		}
	}
	return n, err
}

func TestPacketWriterUntrackedStream(t *testing.T) {
	data := []byte("frame")
	w := &limitedStreamWrite{limit: len(data), got: make([]byte, 0, len(data))}
	frames := []queuedFrame{{buffer: new(deliveryDatagram)}}
	allocs := testing.AllocsPerRun(100, func() {
		w.got = w.got[:0]
		n, err := writeRecords(w, data, frames, []int{0}, []int{len(data)})
		if err != nil || n != len(data) || !bytes.Equal(w.got, data) {
			t.Fatal(n, err, w.got)
		}
	})
	if allocs != 0 {
		t.Fatalf("untracked stream allocated %.1f objects per write", allocs)
	}
}

func TestPacketWriterStreamPrefixAfterAdmission(t *testing.T) {
	b, _ := sharedBinding(t, 1, RelayA)
	b.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return p.Sequence != 1 }
	p := &StreamPair{binding: b, auth: tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, b.Key)}
	p.owner = &SharedStreams{ctx: t.Context(), pairs: map[[16]byte]*StreamPair{b.Delivery.Pair: p}}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	writer := &limitedStreamWrite{Conn: left, limit: 2 + tunnelv1.PeerDeliveryHeaderBytes + tunnelv1.PeerDeliveryTagBytes + tunnelv1.PeerPacketOverhead + 3}
	p.active = &SharedStreamCarrier{StreamCarrier: &StreamCarrier{Conn: writer}, pair: p}
	var r [3]quic.PacketSubmission
	var frames [3]queuedFrame
	for i := range frames {
		data := signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: uint16(i + 1), Payload: bytes.Repeat([]byte{7}, i+1)})
		frames[i] = queuedFrame{data: data, buffer: new(deliveryDatagram)}
	}
	w := packetWrite{receipts: r[:]}
	w.track(packetPlan{count: 3}, frames[:])
	n, err := p.active.sendPackets(t.Context(), frames[:], endpointWrite{})
	releaseFrames(frames[:])
	if n != 1 || !errors.Is(err, io.ErrShortWrite) || writer.calls != 1 {
		t.Fatal(n, err, writer.calls)
	}
	for i, want := range []uint32{0, 2, 0} {
		if _, got, at := r[i].Result(); got != want || at.IsZero() {
			t.Fatal("charged a compacted or partial record", i, got, at)
		}
	}
}

func TestPacketWriterDatagramPrefix(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	batch := &retiringBatch{entered: make(chan [][]byte, 1), release: make(chan struct{})}
	owner := &SharedDatagrams{conn: batch, ctx: ctx, cancel: cancel, peers: make(map[[16]byte]*sharedPeer), lastGeneration: make(map[[16]byte]uint64), wake: make(chan struct{}, 1)}
	defer owner.Close()
	b, _ := sharedBinding(t, 1, RelayA)
	c, err := owner.Register(b)
	if err != nil {
		t.Fatal(err)
	}
	var r [2]quic.PacketSubmission
	var frames [2]queuedFrame
	for i := range frames {
		data := signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: 1, Payload: []byte{42}})
		frames[i] = queuedFrame{data: data, buffer: new(deliveryDatagram)}
	}
	w := packetWrite{receipts: r[:]}
	w.track(packetPlan{count: 2}, frames[:])
	n, err := c.(*SharedDatagramCarrier).sendPackets(ctx, frames[:], time.Now().Add(time.Second), ctx)
	releaseFrames(frames[:])
	if n != 2 || err != nil {
		t.Fatal(n, err)
	}
	owner.wait.Go(owner.writeLoop)
	select {
	case <-batch.entered:
	case <-time.After(time.Second):
		close(batch.release)
		t.Fatal("writer did not enter")
	}
	_, _, before := r[0].Result()
	close(batch.release)
	if err := c.Close(); err != nil || !before.IsZero() {
		t.Fatal("enqueue reported submission", err, before)
	}
	for i, want := range []uint32{1, 0} {
		if _, got, at := r[i].Result(); got != want || at.IsZero() {
			t.Fatal("wrong physical prefix", i, got, at)
		}
	}
}
