package peer

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// the recorder isolates scheduling from QUIC's intentionally lossy receive
// queue. it never blocks a send and retains only the bounded staged workload.
type recordingDatagrams struct{ sent chan []byte }

func (d recordingDatagrams) SupportsDatagrams() bool { return true }
func (d recordingDatagrams) SendDatagrams(ctx context.Context, frames [][]byte, check muxsession.DatagramCheck) (int, error) {
	for i, frame := range frames {
		if check != nil && !check(i, i+1) {
			return i, muxsession.ErrDatagramRefused
		}
		select {
		case d.sent <- bytes.Clone(frame):
		case <-ctx.Done():
			return i, context.Cause(ctx)
		}
	}
	return len(frames), nil
}
func (d recordingDatagrams) ReceiveDatagrams(ctx context.Context, _ []muxsession.OwnedDatagram) (int, error) {
	<-ctx.Done()
	return 0, context.Cause(ctx)
}

var _ muxsession.DatagramSession = recordingDatagrams{}

type congestedBatch struct {
	recordingDatagrams
	calls int
}

func (b *congestedBatch) SendDatagrams(ctx context.Context, packets [][]byte, check muxsession.DatagramCheck) (int, error) {
	b.calls++
	if b.calls == 1 {
		return 0, muxsession.ErrDatagramCongestion
	}
	return b.recordingDatagrams.SendDatagrams(ctx, packets, check)
}

func TestPeerSharedDatagramCongestionKeepsBothRegistrations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &congestedBatch{recordingDatagrams: recordingDatagrams{sent: make(chan []byte, 3)}}
		owner, err := NewSharedDatagrams(t.Context(), conn)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close()
		a, _ := sharedBinding(t, 1, RelayA)
		b, _ := sharedBinding(t, 2, RelayA)
		var attempted, submitted, dropped atomic.Int32
		a.ObservePacket = func(event PacketEvent) {
			switch event.Stage {
			case Attempted:
				attempted.Add(1)
			case Submitted:
				submitted.Add(1)
			case SendDropped:
				dropped.Add(1)
			}
		}
		first, err := owner.Register(a)
		if err != nil {
			t.Fatal(err)
		}
		sibling, err := owner.Register(b)
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range []Carrier{first, sibling, first} {
			binding := a
			if i == 1 {
				binding = b
			}
			if err := c.Send(t.Context(), signedFrame(t, binding)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if n, _, drops := owner.QueueStats(); n != 0 || drops != 1 || conn.calls != 3 || len(conn.sent) != 2 ||
			attempted.Load() != 2 || submitted.Load() != 1 || dropped.Load() != 1 || owner.ctx.Err() != nil {
			t.Fatal("congestion retried a record, lost a sibling or ended the session", n, drops, conn.calls, len(conn.sent))
		}
	})
}

type failingBatch struct {
	muxsession.Session
	recordingDatagrams
	started chan struct{}
	release chan struct{}
	err     error
}

func (b *failingBatch) Done() <-chan struct{} { return nil }

func (b *failingBatch) SendDatagrams(ctx context.Context, packets [][]byte, _ muxsession.DatagramCheck) (int, error) {
	select {
	case <-b.started:
		b.sent <- bytes.Clone(packets[0])
		return 1, nil
	default:
		close(b.started)
		<-b.release
		if b.err == nil {
			return len(packets), nil
		}
		return 0, errors.Join(context.Cause(ctx), b.err)
	}
}

func TestPeerIdleDrainWaitsForPhysicalSubmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		batch := &failingBatch{started: make(chan struct{}), release: make(chan struct{})}
		owner, err := NewSharedDatagrams(t.Context(), batch)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close()
		release := sync.OnceFunc(func() { close(batch.release) })
		defer release()
		a, _ := sharedBinding(t, 1, RelayA)
		carrier, err := owner.Register(a)
		if err != nil {
			t.Fatal(err)
		}
		slot := NewCarrierSlot()
		if err := slot.Install(carrier); err != nil {
			t.Fatal(err)
		}
		defer slot.Close()
		ctx, cancel := context.WithCancel(t.Context())
		e := &Endpoint{ctx: ctx, config: Config{Key: [32]byte{1}, PathTimeout: time.Second},
			binding: testBinding(1), bindingActive: true, drainUntil: time.Now().Add(time.Second)}
		p := &path{carrier: slot, revision: slot.Generation(), queue: newFrameQueue(2)}
		e.paths[RelayA] = p
		e.wait.Go(func() { e.sendLoop(RelayA, p) })
		defer func() { cancel(); e.wait.Wait() }()
		result := make(chan error, 1)
		go func() {
			_, err := e.WriteTo([]byte("final packet"), e.RemoteAddr())
			result <- err
		}()
		<-batch.started
		synctest.Wait()
		if len(result) != 0 {
			t.Error("idle drain returned with a physical write still in flight")
		}
		deadline, stop := context.WithTimeout(ctx, time.Millisecond)
		defer stop()
		if err := carrier.(*SharedDatagramCarrier).flush(deadline); !errors.Is(err, context.DeadlineExceeded) {
			t.Error("stalled write did not respect drain deadline", err)
		}
		release()
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if err := slot.Install(nil); err != nil {
			t.Fatal(err)
		}
		if err := carrier.(*SharedDatagramCarrier).flush(ctx); !errors.Is(err, net.ErrClosed) {
			t.Fatal("retired queue reported a successful drain", err)
		}
	})
}

func TestPeerEndpointOverflowObservesOnlyCurrentCarrier(t *testing.T) {
	slot := NewCarrierSlot()
	defer slot.Close()
	var events []PacketEvent
	e := &Endpoint{binding: testBinding(1), bindingActive: true, input: testInput(0)}
	e.config.Key[0] = 1
	e.config.ObservePacket = func(event PacketEvent) { events = append(events, event) }
	p := &path{carrier: slot, queue: newFrameQueue(0)}
	e.paths[RelayA] = p
	if err := slot.Install(WithCarrierClose(&registeredStreamCarrier{}, func() error { return nil })); err != nil {
		t.Fatal(err)
	}
	revision := slot.Generation()
	packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: 1, Total: 1200, Payload: make([]byte, 1000)}
	if e.enqueueLocked(RelayA, packet, revision) {
		t.Fatal("full queue accepted output")
	}
	e.assemble(p, packet, revision)
	packet.Fragment, packet.Payload = 1, packet.Payload[:200]
	e.assemble(p, packet, revision)
	e.assemble(p, packet, revision)
	if err := slot.Install(WithCarrierClose(&SharedDatagramCarrier{}, func() error { return nil })); err != nil {
		t.Fatal(err)
	}
	if _, ok := revision.packetCarrier(RelayA); ok {
		t.Fatal("retired stream attributed to a replacement")
	}
	packet.Sequence = 2
	e.enqueueLocked(RelayA, packet, slot.Generation())
	want := []PacketEvent{
		{RelayWSS, RelayA, Attempted, packet.Kind, 1000},
		{RelayWSS, RelayA, SendDropped, packet.Kind, 1000},
		{RelayWSS, RelayA, ReceiveDropped, packet.Kind, 1200},
		{RelayUDP, RelayA, Attempted, packet.Kind, 200},
		{RelayUDP, RelayA, SendDropped, packet.Kind, 200},
	}
	if !slices.Equal(events, want) {
		t.Fatalf("endpoint overflow: got %v, want %v", events, want)
	}
}

func TestPeerSharedDatagramPhysicalFailureSurvivesRetirement(t *testing.T) {
	for _, retire := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "retired"}[retire], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				batch := &failingBatch{
					recordingDatagrams: recordingDatagrams{sent: make(chan []byte, 1)},
					started:            make(chan struct{}),
					release:            make(chan struct{}),
					err:                errors.New("physical write failed"),
				}
				session, err := NewSharedSession(t.Context(), batch)
				if err != nil {
					t.Fatal(err)
				}
				defer session.Close()
				a, _ := sharedBinding(t, 1, RelayA)
				carrier, err := session.Register(a, true)
				if err != nil {
					t.Fatal(err)
				}
				if err := carrier.Send(t.Context(), signedFrame(t, a)); err != nil {
					t.Fatal(err)
				}
				<-batch.started
				done := make(chan error, 1)
				if retire {
					go func() { done <- carrier.Close() }()
					synctest.Wait()
					if len(done) != 0 {
						t.Error("registration returned before physical completion")
					}
				}
				close(batch.release)
				if retire {
					if err := <-done; !errors.Is(err, batch.err) {
						t.Fatal("cancellation hid physical failure", err)
					}
					b, _ := sharedBinding(t, 2, RelayA)
					sibling, err := session.Register(b, true)
					if err != nil {
						t.Fatal(err)
					}
					if err := sibling.Send(t.Context(), signedFrame(t, b)); err != nil {
						t.Fatal(err)
					}
					<-batch.sent
					if err := sibling.Close(); err != nil {
						t.Fatal("sibling inherited retired error", err)
					}
				} else {
					<-session.Done()
				}
				if err := carrier.Close(); !errors.Is(err, batch.err) {
					t.Fatal("registration lost physical failure", err)
				}
				if err := session.Close(); !errors.Is(err, batch.err) {
					t.Fatal("session lost physical failure", err)
				}
			})
		})
	}
}

// hold the borrowed batch until retirement, then report a submitted prefix.
// the scheduler cannot reuse either buffer while the transport owns them.
type retiringBatch struct {
	recordingDatagrams
	entered chan [][]byte
	release chan struct{}
}

// hold the second physical submission until the test changes authority.
type splitBatch struct {
	recordingDatagrams
	entered chan struct{}
	resume  chan struct{}
}

func (b *splitBatch) SendDatagrams(ctx context.Context, packets [][]byte, check muxsession.DatagramCheck) (int, error) {
	if len(packets) != 2 || check == nil || !check(0, 2) {
		return 0, ErrConfiguration
	}
	close(b.entered)
	select {
	case <-ctx.Done():
		return 1, ctx.Err()
	case <-b.resume:
	}
	if !check(1, 2) {
		return 1, muxsession.ErrDatagramRefused
	}
	return 2, nil
}

func TestPeerRelaySubmissionRechecksUnsentSuffix(t *testing.T) {
	for _, cut := range []string{"suspend", "size", "authority", "deadline", "live"} {
		t.Run(cut, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				batch := &splitBatch{entered: make(chan struct{}), resume: make(chan struct{})}
				owner, err := NewSharedDatagrams(t.Context(), batch)
				if err != nil {
					t.Fatal(err)
				}
				defer owner.Close()
				var denied atomic.Bool
				var counts [SendDropped + 1]atomic.Int32
				b, _ := sharedBinding(t, 1, RelayA)
				b.AdmitPacket = func(p tunnelv1.PeerPacket) bool {
					return !denied.Load() || p.Sequence != 2
				}
				b.ObservePacket = func(event PacketEvent) { counts[event.Stage].Add(1) }
				c, err := owner.Register(b)
				if err != nil {
					t.Fatal(err)
				}
				slot := NewCarrierSlot()
				defer slot.Close()
				if err := slot.Install(c); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				e := &Endpoint{ctx: ctx, config: Config{Key: b.Key, PathTimeout: time.Second}, binding: testBinding(1), bindingActive: true}
				p := &path{carrier: slot, revision: slot.Generation(), queue: newFrameQueue(packetQueue),
					size: &packetSize{until: time.Now().Add(time.Minute)}}
				e.paths[RelayA] = p
				const size = tunnelv1.MaxPeerPacketBytes
				for i := range 2 {
					if !e.enqueueLocked(RelayA, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1),
						Total: size, Payload: make([]byte, size)}, p.revision) {
						t.Fatal("enqueue failed")
					}
				}
				e.wait.Go(func() { e.sendLoop(RelayA, p) })
				synctest.Wait()
				select {
				case <-batch.entered:
				default:
					t.Fatal("writer never received both records")
				}
				switch cut {
				case "suspend":
					e.SuspendBinding()
				case "size":
					e.mu.Lock()
					p.size.until = time.Now()
					e.mu.Unlock()
				case "authority":
					denied.Store(true)
				case "deadline":
					time.Sleep(time.Second)
				}
				close(batch.resume)
				synctest.Wait()
				cancel()
				e.wait.Wait()
				want := int32(1)
				if cut == "live" {
					want = 2
				}
				if counts[Attempted].Load() != 2 || counts[Submitted].Load() != want || counts[SendDropped].Load() != 2-want || owner.ctx.Err() != nil {
					t.Fatal("wrong physical result or retired shared session", counts[Submitted].Load(), counts[SendDropped].Load(), owner.ctx.Err())
				}
			})
		})
	}
}

func TestPeerForwardingSlotRetirementStopsPhysicalSuffix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		batch := &splitBatch{entered: make(chan struct{}), resume: make(chan struct{})}
		owner, err := NewSharedDatagrams(t.Context(), batch)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close()
		binding, _ := sharedBinding(t, 1, RelayA)
		var counts [SendDropped + 1]atomic.Int32
		binding.ObservePacket = func(event PacketEvent) { counts[event.Stage].Add(1) }
		carrier, err := owner.Register(binding)
		if err != nil {
			t.Fatal(err)
		}
		d := carrier.(*SharedDatagramCarrier)
		slot, retire := context.WithCancel(t.Context())
		defer retire()
		frames := []ForwardDatagram{{Data: signedFrame(t, binding)}, {Data: signedFrame(t, binding)}}
		if err := d.SendPacketsBefore(t.Context(), frames, time.Now().Add(time.Second), slot); err != nil {
			t.Fatal(err)
		}
		<-batch.entered
		// the slot has canceled the destination but hasn't closed its
		// registration yet. only the first datagram reached the socket.
		retire()
		close(batch.resume)
		if err := d.flush(t.Context()); err != nil || counts[Submitted].Load() != 1 || counts[SendDropped].Load() != 1 {
			t.Fatal("submitted a retired suffix or lost the accepted prefix", err)
		}
	})
}

func (b *retiringBatch) SendDatagrams(ctx context.Context, packets [][]byte, _ muxsession.DatagramCheck) (int, error) {
	b.entered <- packets
	<-ctx.Done()
	<-b.release
	return 1, context.Cause(ctx)
}

func TestPeerSharedDatagramRetirementJoinsPrefixAndFencesQueuedAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		batch := &retiringBatch{entered: make(chan [][]byte, 1), release: make(chan struct{})}
		owner := &SharedDatagrams{conn: batch, ctx: ctx, cancel: cancel, peers: make(map[[16]byte]*sharedPeer), lastGeneration: make(map[[16]byte]uint64), wake: make(chan struct{}, 1)}
		defer owner.Close()
		var revoked atomic.Bool
		b, _ := sharedBinding(t, 1, RelayA)
		b.AdmitPacket = func(packet tunnelv1.PeerPacket) bool {
			return packet.Sequence != 2 || !revoked.Load()
		}
		var counts [5]atomic.Int32
		b.ObservePacket = func(event PacketEvent) { counts[event.Stage].Add(int32(event.Bytes)) }
		carrier, err := owner.Register(b)
		if err != nil {
			t.Fatal(err)
		}
		d := carrier.(*SharedDatagramCarrier)
		for i := 1; i <= 4; i++ {
			until := time.Now().Add(time.Minute)
			if i == 3 {
				until = time.Now().Add(time.Millisecond)
			}
			frame := signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i), Total: uint16(i), Payload: bytes.Repeat([]byte{byte(i)}, i)})
			if err := d.SendPacketsBefore(ctx, []ForwardDatagram{{Data: frame}}, until, nil); err != nil {
				t.Fatal(err)
			}
			clear(frame)
		}
		revoked.Store(true)
		time.Sleep(time.Millisecond)
		owner.wait.Go(owner.writeLoop)
		borrowed := <-batch.entered
		done := make(chan error, 1)
		go func() { done <- d.Close() }()
		synctest.Wait()
		if len(done) != 0 || len(borrowed) != 2 || counts[Submitted].Load() != 0 || counts[SendDropped].Load() != 5 {
			t.Error("retirement did not wait for live records or submitted invalid packets", len(done), len(borrowed), counts[Submitted].Load(), counts[SendDropped].Load())
		}
		for i, wire := range borrowed {
			_, raw, err := d.peer.auth.Open(wire)
			p, parseErr := tunnelv1.ParseRelayPeerPacket(raw)
			if err != nil || parseErr != nil || p.Sequence != uint64(1+3*i) {
				t.Error("borrowed record changed", i, err, parseErr)
			}
		}
		close(batch.release)
		if err := <-done; err != nil || counts[Attempted].Load() != 10 || counts[Submitted].Load() != 1 || counts[SendDropped].Load() != 9 || ctx.Err() != nil {
			t.Fatal("retirement lost the accepted prefix or canceled the session", err, counts[Attempted].Load(), counts[Submitted].Load(), counts[SendDropped].Load(), ctx.Err())
		}
	})
}

func TestPeerEndpointBurstTransfersOnlyAdmittedBuffers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// stage a burst without a physical writer so we can inspect ownership.
	owner := &SharedDatagrams{ctx: ctx, cancel: cancel, peers: make(map[[16]byte]*sharedPeer), lastGeneration: make(map[[16]byte]uint64), wake: make(chan struct{}, 1)}
	defer owner.Close()
	b, _ := sharedBinding(t, 1, RelayA)
	b.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return p.Sequence != 2 }
	carrier, err := owner.Register(b)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	d := carrier.(*SharedDatagramCarrier)
	e := &Endpoint{config: Config{Key: [32]byte{9}}, binding: testBinding(1), bindingActive: true}
	p := &path{queue: newFrameQueue(directBurst)}
	e.paths[RelayA] = p
	var frames [3]queuedFrame
	var original [3]*deliveryDatagram
	for i := range frames {
		data := bytes.Repeat([]byte{byte(i + 1)}, tunnelv1.MaxPeerPacketBytes)
		if !e.enqueueLocked(RelayA, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: uint16(len(data)), Payload: data}, carrierRevision{}) {
			t.Fatal("queue refused packet", i)
		}
		clear(data)
		frames[i] = p.queue.pop()
		original[i] = frames[i].buffer
	}
	if n, err := d.sendPackets(ctx, frames[:], time.Now().Add(time.Second), ctx); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	if frames[0].buffer != nil || frames[1].buffer != original[1] || frames[2].buffer != nil || len(d.peer.out) != 2 {
		t.Fatal("wrong endpoint or scheduler ownership after a refusal")
	}
	frames[1].buffer.release()
	verify := tunnelv1.NewPeerPacketAuth(e.config.Key).WithWholeRelay()
	for i, buf := range d.peer.out {
		delivery, frame, err := d.peer.auth.Open(buf.data[:buf.n])
		if err != nil || delivery != b.Delivery || buf != original[2*i] {
			t.Fatal("wrong envelope or copied buffer", i, err)
		}
		packet, err := verify.Verify(frame)
		want := byte(2*i + 1)
		if err != nil || packet.Sequence != uint64(want) || !bytes.Equal(packet.Payload, bytes.Repeat([]byte{want}, tunnelv1.MaxPeerPacketBytes)) {
			t.Fatal("in-place seal changed inner packet", i, err)
		}
	}
}

type stalledDatagrams struct {
	started chan struct{}
	once    sync.Once
}

func (*stalledDatagrams) SupportsDatagrams() bool { return true }
func (d *stalledDatagrams) SendDatagrams(ctx context.Context, _ [][]byte, _ muxsession.DatagramCheck) (int, error) {
	d.once.Do(func() { close(d.started) })
	<-ctx.Done()
	return 0, context.Cause(ctx)
}
func (*stalledDatagrams) ReceiveDatagrams(ctx context.Context, _ []muxsession.OwnedDatagram) (int, error) {
	<-ctx.Done()
	return 0, context.Cause(ctx)
}

var _ muxsession.DatagramSession = (*stalledDatagrams)(nil)

func TestPeerSharedDatagramsCloseJoinsStalledOuterSubmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	transport := &stalledDatagrams{started: make(chan struct{})}
	owner, err := NewSharedDatagrams(ctx, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	binding, _ := sharedBinding(t, 1, RelayA)
	carrier, err := owner.Register(binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := carrier.Send(ctx, signedFrame(t, binding)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-transport.started:
	case <-ctx.Done():
		t.Fatal("outer submission did not start")
	}
	done := make(chan error, 1)
	go func() { done <- owner.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("shared owner waited for outer session shutdown")
	}
	if err := ctx.Err(); err != nil {
		t.Fatal("borrower close canceled shared transport lifetime", err)
	}
	if _, err := carrier.Receive(ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatal("stopped registration retained packet reader", err)
	}
}

func TestPeerSharedDatagramsRetirementInterruptsStalledSubmission(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "new generation"}[replace], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			transport := &stalledDatagrams{started: make(chan struct{})}
			owner, err := NewSharedDatagrams(ctx, transport)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = owner.Close() })
			binding, _ := sharedBinding(t, 1, RelayA)
			carrier, err := owner.Register(binding)
			if err != nil {
				t.Fatal(err)
			}
			if err := carrier.Send(ctx, signedFrame(t, binding)); err != nil {
				t.Fatal(err)
			}
			select {
			case <-transport.started:
			case <-ctx.Done():
				t.Fatal("outer submission did not start")
			}
			retired := make(chan error, 1)
			go func() {
				if replace {
					binding.Delivery.Generation++
					_, err := owner.Register(binding)
					retired <- err
				} else {
					retired <- carrier.Close()
				}
			}()
			select {
			case err := <-retired:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("registration retirement waited for outer queue")
			}
			if _, err := carrier.Receive(ctx); !errors.Is(err, net.ErrClosed) {
				t.Fatal("retired registration retained packet reader", err)
			}
			other, _ := sharedBinding(t, 2, RelayA)
			if _, err := owner.Register(other); err != nil || owner.ctx.Err() != nil {
				t.Fatal("retirement canceled the shared owner", err, owner.ctx.Err())
			}
		})
	}
}

type recordingTurns struct {
	recordingDatagrams
	calls atomic.Int32
}

func (r *recordingTurns) SendDatagrams(ctx context.Context, frames [][]byte, check muxsession.DatagramCheck) (int, error) {
	r.calls.Add(1)
	return r.recordingDatagrams.SendDatagrams(ctx, frames, check)
}

func TestPeerSharedDatagramsRoundRobinAndQueueBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	recorder := &recordingTurns{recordingDatagrams: recordingDatagrams{sent: make(chan []byte, sharedGlobalQueue)}}
	// stage work through the real registration and Send paths before starting
	// the real writer. no scheduler timing can drain queues during this setup.
	owner := &SharedDatagrams{conn: recorder, ctx: ctx, cancel: cancel,
		peers: make(map[[16]byte]*sharedPeer), lastGeneration: make(map[[16]byte]uint64), wake: make(chan struct{}, 1)}
	t.Cleanup(func() { _ = owner.Close() })
	const senders = sharedGlobalQueue / sharedQueuePerPeer
	for index := range senders {
		binding, _ := sharedBinding(t, byte(index+1), RelayA)
		carrier, err := owner.Register(binding)
		if err != nil {
			t.Fatal(err)
		}
		defer carrier.Close()
		frame := signedFrame(t, binding)
		for range sharedQueuePerPeer {
			if err := carrier.Send(ctx, frame); err != nil {
				t.Fatal(err)
			}
		}
		if err := carrier.Send(ctx, frame); err != ErrFrameDropped {
			t.Fatal("per-peer overflow was not reported", err)
		}
		if len(owner.order[index].out) != sharedQueuePerPeer || owner.order[index].drops != 1 {
			t.Fatal("per-peer queue did not bound and drop overflow")
		}
	}
	extra, _ := sharedBinding(t, byte(senders+1), RelayA)
	extraCarrier, err := owner.Register(extra)
	if err != nil {
		t.Fatal(err)
	}
	defer extraCarrier.Close()
	if err := extraCarrier.Send(ctx, signedFrame(t, extra)); err != ErrFrameDropped {
		t.Fatal(err)
	}
	queued, peak, drops := owner.QueueStats()
	if queued != sharedGlobalQueue || peak != sharedGlobalQueue || drops != senders+1 || len(owner.order[senders].out) != 0 {
		t.Fatal("global queue did not bound and drop overflow", queued, peak, drops)
	}
	owner.wait.Go(owner.writeLoop)
	for packet := range sharedGlobalQueue {
		select {
		case frame := <-recorder.sent:
			delivery, err := tunnelv1.ParsePeerDeliveryHeader(frame[:tunnelv1.PeerDeliveryHeaderBytes])
			if err != nil || delivery.Pair[0] != byte(packet%senders+1) {
				t.Fatal("busy peer displaced a sibling's turn", packet, delivery, err)
			}
		case <-ctx.Done():
			t.Fatal("bounded writer did not drain", context.Cause(ctx))
		}
	}
	if queued, _, _ := owner.QueueStats(); queued != 0 {
		t.Fatal("writer did not release global capacity", queued)
	}
	if got := recorder.calls.Load(); got != sharedGlobalQueue/muxsession.DatagramBurst {
		t.Fatal("competing peers lost physical batching", got)
	}
}

// hold the socket after accepting the first record of A B A B. the second
// call must contain only the other A, even if B interrupted the whole call.
type interruptedTurn struct {
	recordingDatagrams
	entered chan struct{}
	resume  chan struct{}
	calls   int
	size    bool
}

func (b *interruptedTurn) SendDatagrams(ctx context.Context, packets [][]byte, check muxsession.DatagramCheck) (int, error) {
	b.calls++
	if b.calls == 1 {
		if len(packets) != 4 || !check(0, 4) {
			return 0, ErrConfiguration
		}
		b.sent <- bytes.Clone(packets[0])
		close(b.entered)
		select {
		case <-ctx.Done():
			return 1, context.Cause(ctx)
		case <-b.resume:
			if b.size {
				return 1, &quic.DatagramTooLargeError{}
			}
			if !check(1, 4) {
				return 1, muxsession.ErrDatagramRefused
			}
			return 1, ErrConfiguration
		}
	}
	return b.recordingDatagrams.SendDatagrams(ctx, packets, check)
}

func TestPeerMixedTurnKeepsOnlyLiveUnsentRecords(t *testing.T) {
	for _, cut := range []string{"retire", "revoke", "source", "size"} {
		t.Run(cut, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				wire := &interruptedTurn{recordingDatagrams: recordingDatagrams{sent: make(chan []byte, 4)},
					entered: make(chan struct{}), resume: make(chan struct{}), size: cut == "size"}
				s := &SharedDatagrams{conn: wire, ctx: ctx, cancel: cancel, peers: make(map[[16]byte]*sharedPeer),
					lastGeneration: make(map[[16]byte]uint64), wake: make(chan struct{}, 1)}
				defer s.Close()
				var peers [2]*SharedDatagramCarrier
				var denied atomic.Bool
				var sourceDenied atomic.Bool
				var submitted, dropped [2]atomic.Int32
				for i := range peers {
					b, other := sharedBinding(t, byte(i+1), RelayA)
					b.AdmitPacket = func(tunnelv1.PeerPacket) bool { return i == 0 || !denied.Load() }
					b.ObservePacket = func(event PacketEvent) {
						switch event.Stage {
						case Submitted:
							submitted[i].Add(1)
						case SendDropped:
							dropped[i].Add(1)
						}
					}
					c, err := s.Register(b)
					if err != nil {
						t.Fatal(err)
					}
					peers[i] = c.(*SharedDatagramCarrier)
					if cut == "source" && i == 1 {
						other.AdmitPacket = func(tunnelv1.PeerPacket) bool { return !sourceDenied.Load() }
						_, frames := verifiedForwardPair(t, b, other)
						defer releaseDatagrams(frames[:])
						if err := peers[i].SendPacketsBefore(ctx, frames[:], time.Now().Add(time.Second), nil); err != nil {
							t.Fatal(err)
						}
						continue
					}
					for seq := range 2 {
						raw := signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(seq + 1), Total: 1, Payload: []byte{byte(seq)}})
						if err := c.Send(ctx, raw); err != nil {
							t.Fatal(err)
						}
					}
				}
				s.wait.Go(s.writeLoop)
				synctest.Wait()
				select {
				case <-wire.entered:
				default:
					t.Fatal("the writer did not combine the ready peers")
				}
				if cut == "retire" {
					if err := peers[1].Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					denied.Store(cut == "revoke")
					sourceDenied.Store(cut == "source")
					close(wire.resume)
				}
				synctest.Wait()
				if peers[0].peer.tooLarge.Load() != 0 || (peers[1].peer.tooLarge.Load() == 1) != wire.size {
					t.Fatal("wrong size rejection attribution")
				}
				if wire.calls != 2 || len(wire.sent) != 2 || ctx.Err() != nil || submitted[0].Load() != 2 ||
					submitted[1].Load() != 0 || dropped[0].Load() != 0 || dropped[1].Load() != 2 {
					t.Fatal("wrong completion after a mixed partial send", wire.calls, len(wire.sent), ctx.Err())
				}
				for seq := range 2 {
					d, _, packet, err := peers[0].peer.receiveAuth.OpenPacket(<-wire.sent)
					if err != nil || d != peers[0].peer.binding.Delivery || packet.Sequence != uint64(seq+1) {
						t.Fatal("replayed or misdirected record", seq, err)
					}
				}
				for _, c := range peers {
					if err := c.Close(); err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

func TestPeerSharedDatagramPacingJoinsReplacementAndReleasesQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := &stalledDatagrams{started: make(chan struct{})}
		owner, err := NewSharedDatagrams(t.Context(), transport)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close()
		binding, _ := sharedBinding(t, 1, RelayA)
		carrier, err := owner.Register(binding)
		if err != nil {
			t.Fatal(err)
		}
		slot := NewCarrierSlot()
		defer slot.Close()
		if err := slot.Install(carrier); err != nil {
			t.Fatal(err)
		}
		frame := signedFrame(t, binding)
		if err := carrier.Send(t.Context(), frame); err != nil {
			t.Fatal(err)
		}
		<-transport.started
		now := time.Now()
		revision := slot.Generation()
		queued := make(chan error, 1)
		go func() {
			for range sharedQueuePerPeer / 2 {
				if err := slot.sendRevisionBefore(t.Context(), frame, revision, now.Add(time.Second)); err != nil {
					queued <- err
					return
				}
			}
			queued <- nil
		}()
		synctest.Wait()
		if n, _, _ := owner.QueueStats(); n != sharedQueuePerPeer/2 || len(queued) != 0 {
			t.Fatal("producer did not yield at half capacity", n)
		}
		// another pair can still enter the bounded scheduler.
		second, _ := sharedBinding(t, 2, RelayA)
		sibling, err := owner.Register(second)
		if err != nil {
			t.Fatal(err)
		}
		if err := sibling.Send(t.Context(), signedFrame(t, second)); err != nil {
			t.Fatal(err)
		}
		if err := slot.Install(sibling); err != nil {
			t.Fatal(err)
		}
		if err := <-queued; err != nil || !time.Now().Equal(now) {
			t.Fatal("retirement did not wake the paced producer", err)
		}
		synctest.Wait()
		if n, _, drops := owner.QueueStats(); n != 0 || drops != 0 || !slot.Generation().available() {
			t.Fatal("old queue or cancellation leaked into replacement", n, drops)
		}
	})
}

func TestPeerRelayBackpressureOnlyWaitsAtFullDestination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := &stalledDatagrams{started: make(chan struct{})}
		owner, err := NewSharedDatagrams(t.Context(), transport)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close()
		binding, _ := sharedBinding(t, 1, RelayA)
		carrier, err := owner.Register(binding)
		if err != nil {
			t.Fatal(err)
		}
		d := carrier.(*SharedDatagramCarrier)
		frame := signedFrame(t, binding)
		if err := d.Send(t.Context(), frame); err != nil {
			t.Fatal(err)
		}
		<-transport.started
		now := time.Now()
		forward := func() error {
			return d.SendPacketsBefore(t.Context(), []ForwardDatagram{{Data: frame}}, now.Add(time.Second), nil)
		}
		for range sharedQueuePerPeer - 1 {
			if err := forward(); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { done <- forward() }()
		synctest.Wait()
		if n, _, drops := owner.QueueStats(); len(done) != 0 || !now.Equal(time.Now()) || n != sharedQueuePerPeer || drops != 0 {
			t.Fatal("forwarding did not stop at a full destination", n, drops)
		}
		other, _ := sharedBinding(t, 2, RelayA)
		sibling, err := owner.Register(other)
		if err != nil {
			t.Fatal(err)
		}
		if err := sibling.Send(t.Context(), signedFrame(t, other)); err != nil {
			t.Fatal("forwarding blocked a sibling", err)
		}
		if err := <-done; err != nil || time.Since(now) != time.Millisecond || forward() != ErrFrameDropped {
			t.Fatal("stalled destination extended its budget or retried a packet", err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
