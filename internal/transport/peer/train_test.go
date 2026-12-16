package peer

import (
	"bytes"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPacketTrainPreservesBorrowedPrefixAtWrapAndOverflow(t *testing.T) {
	e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
	p := e.paths[Direct]
	p.size = &packetSize{until: time.Now().Add(time.Minute)}
	q := &p.queue
	defer releaseFrames(q.frames)
	// move the head to the last full turn. hold that turn while filling
	// the entire ring behind it, including a short tail at the boundary.
	const size = tunnelv1.MaxPeerPacketBytes
	write := func(first, count int) {
		t.Helper()
		data := make([]byte, size*count)
		for i := range count {
			data[i*size] = byte(first + i)
		}
		if n, err := e.writePackets(data, size); n != len(data) || err != nil {
			t.Fatal(n, err)
		}
		clear(data)
	}
	write(1, packetQueue)
	for q.count != 0 {
		<-q.ready
		releaseFrames(p.takeLocked(directTurn))
	}
	write(65, directTurn)
	<-q.ready
	held := p.takeLocked(directTurn)
	write(89, packetQueue+1)
	if len(held) != directTurn || q.count != packetQueue || p.stats.QueueDrops != 1 || p.stats.PeakQueuedFrames != packetQueue {
		t.Fatal("packet budget changed across the wrap", len(held), q.count, p.stats)
	}
	verify := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeDirect()
	next := 65
	for {
		for _, f := range held {
			packet, err := verify.Verify(f.data)
			if err != nil || packet.Sequence != uint64(next) || len(packet.Payload) != size || packet.Payload[0] != byte(next) {
				t.Fatal("overwritten, repeated or unauthenticated packet", next, err)
			}
			next++
		}
		releaseFrames(held)
		if q.count == 0 {
			break
		}
		<-q.ready
		held = p.takeLocked(directTurn)
	}
	if next != 153 {
		t.Fatal("missing packet after wrap", next)
	}
}

func TestPacketTrainSmallPathKeepsFragmentsAndTailTogether(t *testing.T) {
	e := selectionEndpoint(t, pathselection.PreferDirect, time.Now())
	p := e.paths[Direct]
	defer releaseFrames(p.queue.frames)
	const size = tunnelv1.MaxPeerPacketBytes
	data := bytes.Repeat([]byte{17}, size*5+37)
	if n, err := e.writePackets(data, size); n != len(data) || err != nil {
		t.Fatal(n, err)
	}
	if p.queue.count != 11 {
		t.Fatal("unproved path used whole packets or dropped the short tail", p.queue.count)
	}
	for i := range 11 {
		f := p.queue.pop()
		packet, err := tunnelv1.VerifyPeerPacketFrame(f.data, e.config.Key)
		want := []int{tunnelv1.PeerFragmentBytes, size - tunnelv1.PeerFragmentBytes}[i%2]
		if i == 10 {
			want = 37
		}
		if err != nil || packet.Sequence != uint64(i/2+1) || packet.Fragment != uint8(i%2) || len(packet.Payload) != want {
			t.Fatal("incorrect fragment", i, err)
		}
		f.buffer.release()
	}
}
