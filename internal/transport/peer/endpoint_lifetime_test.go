package peer

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type countedPacket struct {
	data     []byte
	releases int
}

func (b *countedPacket) Release() {
	b.releases++
	clear(b.data)
}

func TestPeerReadyInputOwnershipEndsAtCopyDropOrClose(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	e := &Endpoint{ctx: ctx, cancel: cancel, input: testInput(1), binding: testBinding(1), bindingActive: true}
	defer e.Close()
	p := new(path)
	e.paths[RelayA] = p
	enqueue := func(seq uint64) *countedPacket {
		b := &countedPacket{data: []byte{byte(seq)}}
		frame := ForwardDatagram{nominated: b}
		e.assembleOne(p, tunnelv1.PeerPacket{BindingGeneration: 1, Kind: tunnelv1.PeerData,
			Sequence: seq, Total: 1, Payload: b.data}, carrierRevision{}, &frame)
		frame.Release()
		return b
	}
	first, duplicate, overflow := enqueue(1), enqueue(1), enqueue(2)
	if first.releases != 0 || duplicate.releases != 1 || overflow.releases != 1 {
		t.Fatal("wrong packet retained by the input queue")
	}
	buf := make([]byte, 1)
	if n, _, err := e.ReadFrom(buf); err != nil || n != 1 || buf[0] != 1 || first.releases != 1 {
		t.Fatal("packet storage did not survive through the final copy", n, err)
	}
	stale := enqueue(3)
	e.bindingEpoch++
	candidate := e.popInput()
	if _, ok := e.copyInput(candidate, buf); ok || buf[0] != 1 {
		t.Fatal("stale input escaped the binding fence")
	}
	candidate.release()
	queued := enqueue(4)
	if err := e.Close(); err != nil || stale.releases != 1 || queued.releases != 1 || first.releases != 1 {
		t.Fatal("retirement did not release each packet once", err)
	}
}

func TestPeerInputTurnRechecksConsentAndDeadlineAtCopy(t *testing.T) {
	for _, cut := range []string{"consent", "deadline", "close"} {
		t.Run(cut, func(t *testing.T) {
			slot := NewCarrierSlot()
			defer slot.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e := &Endpoint{ctx: ctx, bindingActive: true, input: testInput(3),
				config: Config{Direct: slot, PathTimeout: time.Minute}}
			e.read.changed = make(chan struct{})
			carrier, remote := memoryPair()
			defer remote.Close()
			checks := 0
			err := slot.install(carrier, func() bool {
				checks++
				if checks == 2 {
					switch cut {
					case "consent":
						return false
					case "deadline":
						_ = e.SetReadDeadline(time.Now())
					case "close":
						cancel()
					}
				}
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
			revision := slot.Generation()
			e.paths[Direct] = &path{carrier: slot, alive: true, ack: time.Now(), revision: revision}
			var batch [3]queuedPacket
			var storage [3]countedPacket
			var dst [3]packetDestination
			for i := range batch {
				storage[i].data = []byte{byte(i + 1)}
				batch[i] = queuedPacket{direct: true, revision: revision, data: storage[i].data, buffer: &storage[i]}
				dst[i].data = []byte{0}
			}
			e.input.Push(batch[:])
			want := []byte{1, 0, 0}
			count := 1
			if cut == "consent" {
				want[1], count = 3, 2
			}
			n, err := e.readInto(dst[:])
			if err != nil || n != count || e.input.Depth() != 0 {
				t.Fatal("wrong committed prefix", n, err)
			}
			for i := range dst {
				if dst[i].data[0] != want[i] || storage[i].releases != 1 {
					t.Fatal("committed stale input or lost storage", i, dst[i], storage[i].releases)
				}
			}
		})
	}
}

func TestPeerFragmentsStayWithTheirFixedCarrier(t *testing.T) {
	e := &Endpoint{input: testInput(packetQueue)}
	left, right := new(path), new(path)
	data := bytes.Repeat([]byte{7}, tunnelv1.MaxPeerPacketBytes)
	first := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: 43, Total: uint16(len(data)), Payload: data[:tunnelv1.PeerFragmentBytes]}
	second := first
	second.Fragment, second.Payload = 1, data[tunnelv1.PeerFragmentBytes:]
	e.assemble(left, first, carrierRevision{})
	e.assemble(right, second, carrierRevision{})
	if e.input.Depth() != 0 {
		t.Fatal("fragments from different relay carriers completed a packet")
	}
	e.assemble(right, first, carrierRevision{})
	if got := e.popInput(); !bytes.Equal(got.data, data) {
		t.Fatal("one carrier could not assemble its own packet")
	}
	e.assemble(right, first, carrierRevision{})
	e.assemble(right, second, carrierRevision{})
	if e.input.Depth() != 0 {
		t.Fatal("completed packet bypassed the replay window")
	}
}

func TestPeerFragmentStorageFollowsPacketThroughRingReuse(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	e := &Endpoint{ctx: ctx, cancel: cancel, input: testInput(2), binding: testBinding(1), bindingActive: true}
	defer e.Close()
	p := new(path)
	e.paths[RelayA] = p
	send := func(seq uint64, piece uint8, value byte) {
		data := bytes.Repeat([]byte{value}, tunnelv1.MaxPeerPacketBytes)
		switch piece {
		case 0:
			data = data[:tunnelv1.PeerFragmentBytes]
		case 1:
			data = data[tunnelv1.PeerFragmentBytes:]
		default:
			piece = 0 // whole packet
		}
		e.assemble(p, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, BindingGeneration: 1,
			Sequence: seq, Fragment: piece, Total: tunnelv1.MaxPeerPacketBytes, Payload: data}, carrierRevision{})
		clear(data)
	}
	const first = 1
	slot := &p.fragments[first]
	send(first, 1, 7)
	held := slot.data
	send(first, 0, 7)
	if held == nil || slot.data != nil || e.input.Depth() != 1 {
		t.Fatal("completed packet still owned by the ring")
	}
	send(first+reassemblySlots, 0, 8)
	send(first+2*reassemblySlots, 1, 9)
	if e.input.Depth() != 1 || slot.data == nil || slot.data == held {
		t.Fatal("new tail reused queued bytes or completed with an old head")
	}
	send(first+2*reassemblySlots, 0, 9)
	if e.input.Depth() != 2 {
		t.Fatal("missing second packet")
	}
	for i, value := range []byte{7, 9} {
		got := e.popInput()
		if i == 0 && got.buffer != held || cap(got.data) != len(got.data) ||
			!bytes.Equal(got.data, bytes.Repeat([]byte{value}, tunnelv1.MaxPeerPacketBytes)) {
			t.Fatal("ring reuse changed the queued packet", i)
		}
		got.release()
	}
	send(first+3*reassemblySlots, 1, 10)
	send(first+3*reassemblySlots, 2, 11)
	if slot.data != nil || e.input.Depth() != 1 {
		t.Fatal("whole packet did not retire the pending tail")
	}
	send(first+4*reassemblySlots, 0, 12)
	if slot.data == nil {
		t.Fatal("missing incomplete packet at close")
	}
	if err := e.Close(); err != nil || slot.data != nil || e.input.Depth() != 0 {
		t.Fatal("close retained incomplete or queued packet", err)
	}
}

func TestPeerQueuedInputHonorsDeadlineAndClose(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(map[bool]string{false: "deadline", true: "close"}[closing], func(t *testing.T) {
			left, sender := memoryPair()
			defer sender.Close()
			right, unused := memoryPair()
			defer unused.Close()
			e, err := New(t.Context(), Config{Key: [32]byte{1}, Paths: [pathCount]Carrier{left, right}})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			e.input.Push([]queuedPacket{{data: []byte("queued before the fence")}})
			want := os.ErrDeadlineExceeded
			if closing {
				want = net.ErrClosed
				if err := e.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				_ = e.SetDeadline(time.Now().Add(-time.Second))
			}
			buffer := bytes.Repeat([]byte{0x7f}, 32)
			if n, _, err := e.ReadFrom(buffer); n != 0 || !errors.Is(err, want) || !bytes.Equal(buffer, bytes.Repeat([]byte{0x7f}, 32)) {
				t.Fatal("queued packet committed after its input fence", n, err)
			}
			if _, err := e.WriteTo([]byte("forbidden"), e.RemoteAddr()); !errors.Is(err, want) {
				t.Fatal("endpoint accepted output after its fence", err)
			}
		})
	}
}

func TestPeerBothTerminalCarriersEndPacketReads(t *testing.T) {
	left, unusedLeft := memoryPair()
	defer unusedLeft.Close()
	right, unusedRight := memoryPair()
	defer unusedRight.Close()
	e, err := New(t.Context(), Config{Key: [32]byte{1}, Paths: [pathCount]Carrier{left, right}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	_ = left.Close()
	// one failed fixed carrier must leave its sibling available.
	e.fail(RelayA)
	if _, err := e.WriteTo([]byte("sibling"), e.RemoteAddr()); err != nil {
		t.Fatal(err)
	}
	_ = right.Close()
	_ = e.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := e.ReadFrom(make([]byte, 32)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("terminal carriers waited for idle timeout", err)
	}
	if _, err := e.WriteTo([]byte("forbidden"), e.RemoteAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatal("terminal carriers accepted output", err)
	}
}

type heldEndpointCarrier struct {
	Carrier
	read     bool
	entered  chan struct{}
	canceled chan struct{}
	release  chan struct{}
	closed   chan struct{}
	once     sync.Once
	err      error
}

func (c *heldEndpointCarrier) call(ctx context.Context) error {
	close(c.entered)
	<-ctx.Done()
	close(c.canceled)
	<-c.release
	return ctx.Err()
}

func (c *heldEndpointCarrier) Send(ctx context.Context, b []byte) error {
	if !c.read {
		return c.call(ctx)
	}
	return c.Carrier.Send(ctx, b)
}

func (c *heldEndpointCarrier) Receive(ctx context.Context) ([]byte, error) {
	if c.read {
		return nil, c.call(ctx)
	}
	return c.Carrier.Receive(ctx)
}

func (c *heldEndpointCarrier) Close() error {
	c.once.Do(func() { _ = c.Carrier.Close(); close(c.closed) })
	return c.err
}

func TestPeerEndpointCloseFencesAndJoinsEnteredCarrierCalls(t *testing.T) {
	for _, read := range []bool{false, true} {
		t.Run(map[bool]string{false: "send", true: "receive"}[read], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			left, sender := memoryPair()
			defer sender.Close()
			right, unused := memoryPair()
			defer unused.Close()
			closeErr := errors.New("first physical close")
			held := &heldEndpointCarrier{Carrier: left, read: read, entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{}), err: closeErr}
			release := sync.OnceFunc(func() { close(held.release) })
			defer release()
			e, err := New(ctx, Config{Key: [32]byte{1}, Paths: [pathCount]Carrier{held, right}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { release(); _ = e.Close() }()
			awaitEndpointSignal(t, ctx, held.entered)
			closed := make(chan error, 2)
			go func() { closed <- e.Close() }()
			awaitEndpointSignal(t, ctx, held.canceled)
			awaitEndpointSignal(t, ctx, held.closed)
			go func() { closed <- e.Close() }()
			if _, err := e.WriteTo([]byte("forbidden"), e.RemoteAddr()); !errors.Is(err, net.ErrClosed) {
				t.Fatal("close did not fence new output", err)
			}
			if _, _, err := e.ReadFrom(make([]byte, 32)); !errors.Is(err, net.ErrClosed) {
				t.Fatal("close did not fence new input", err)
			}
			select {
			case err := <-closed:
				t.Fatal("close returned before entered carrier work completed", err)
			default:
			}
			// another pair is independent of this pair's held cleanup.
			a, b := memoryPair()
			c, d := memoryPair()
			first, err := New(ctx, Config{Key: [32]byte{2}, Paths: [pathCount]Carrier{a, c}})
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			second, err := New(ctx, Config{Key: [32]byte{2}, Role: 1, Paths: [pathCount]Carrier{b, d}})
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			if _, err := first.WriteTo([]byte("independent"), first.RemoteAddr()); err != nil {
				t.Fatal(err)
			}
			_ = second.SetReadDeadline(time.Now().Add(time.Second))
			var buffer [32]byte
			if n, _, err := second.ReadFrom(buffer[:]); err != nil || string(buffer[:n]) != "independent" {
				t.Fatal("one pair's cleanup blocked its sibling", err)
			}
			release()
			for range 2 {
				select {
				case err := <-closed:
					if !errors.Is(err, closeErr) {
						t.Fatal("concurrent closer lost the physical close result", err)
					}
				case <-ctx.Done():
					t.Fatal("endpoint did not join", ctx.Err())
				}
			}
		})
	}
}

func awaitEndpointSignal(t *testing.T, ctx context.Context, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

type failedFlushCarrier struct {
	Carrier
	entered chan struct{}
	release chan struct{}
}

func (c *failedFlushCarrier) Send(context.Context, []byte) error {
	close(c.entered)
	<-c.release
	return net.ErrClosed
}

func TestPeerFailedSlotSendIsNotSubmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	left, right := memoryPair()
	defer right.Close()
	carrier := &failedFlushCarrier{Carrier: left, entered: make(chan struct{}), release: make(chan struct{})}
	slot := NewCarrierSlot()
	if err := slot.Install(carrier); err != nil {
		t.Fatal(err)
	}
	e, err := New(ctx, Config{Key: [32]byte{1}, Paths: [pathCount]Carrier{slot, NewCarrierSlot()},
		ProbeInterval: time.Hour, PathTimeout: 3 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	release := sync.OnceFunc(func() { close(carrier.release) })
	defer release()
	awaitEndpointSignal(t, ctx, carrier.entered)
	release()
	if err := e.flush(ctx, e.paths[RelayA]); err != nil {
		t.Fatal(err)
	}
	if stats := e.Stats(RelayA); stats.SentFrames != 0 || stats.DroppedFrames != 1 || stats.QueueDrops != 0 {
		t.Fatal("failed probe was counted as sent or as a queue drop", stats)
	}
}

func TestPeerDeclinedProbeIsNotNetworkLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	slot := NewCarrierSlot()
	pair := &StreamPair{owner: &SharedStreams{}, done: make(chan struct{}), pending: make(chan *SharedStreamCarrier, 1)}
	if err := slot.Install(pair.Carrier(false)); err != nil {
		t.Fatal(err)
	}
	revision := slot.Generation()
	e := &Endpoint{ctx: ctx, config: Config{Key: [32]byte{1}, PathTimeout: time.Second}, binding: testBinding(1), bindingActive: true}
	p := &path{carrier: slot, revision: revision, queue: newFrameQueue(2)}
	e.paths[RelayA] = p
	now := time.Now()
	e.probeLocked(RelayA, now)
	e.wait.Go(func() { e.sendLoop(RelayA, p) })
	defer func() {
		cancel()
		e.wait.Wait()
		_ = slot.Close()
	}()
	if err := e.flush(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.quality.expire(now.Add(2*time.Second), time.Second, &p.stats)
	if p.stats.SentFrames != 0 || p.stats.DroppedFrames != 1 || p.stats.UnansweredProbes != 0 || slot.Generation() != revision {
		t.Fatal("passive stream reported a send, network loss, or retirement", p.stats)
	}
}

func TestPeerFlushObservesSenderFailureAfterQueuingItsMarker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	left, right := memoryPair()
	defer right.Close()
	carrier := &failedFlushCarrier{Carrier: left, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(carrier.release) })
	defer release()
	e, err := New(ctx, Config{Key: [32]byte{1}, Paths: [pathCount]Carrier{carrier, NewCarrierSlot()},
		ProbeInterval: time.Hour, PathTimeout: 3 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { release(); _ = e.Close() }()
	awaitEndpointSignal(t, ctx, carrier.entered)
	result := make(chan error, 1)
	go func() { result <- e.flush(ctx, e.paths[RelayA]) }()
	// the failed sender is still inside Send. consume only the marker to prove
	// flush passed its initial failed-path check before the sender retires.
	for {
		select {
		case <-e.paths[RelayA].queue.ready:
			e.mu.Lock()
			frame := e.paths[RelayA].queue.popReady()
			e.mu.Unlock()
			if frame.flushed != nil {
				release()
				select {
				case err := <-result:
					if err != nil {
						t.Fatal("flush waited for a retired sender", err)
					}
				case <-ctx.Done():
					t.Fatal("flush did not join its sender", ctx.Err())
				}
				return
			}
		case <-ctx.Done():
			t.Fatal("flush did not queue its marker", ctx.Err())
		}
	}
}
