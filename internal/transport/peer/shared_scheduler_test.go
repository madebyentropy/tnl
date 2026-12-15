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
)

// the recorder isolates scheduling from QUIC's intentionally lossy receive
// queue. it never blocks a send and retains only the bounded staged workload.
type recordingDatagrams struct{ sent chan []byte }

func (d recordingDatagrams) SupportsDatagrams() bool { return true }
func (d recordingDatagrams) SendDatagram(_ context.Context, frame []byte) error {
	d.sent <- bytes.Clone(frame)
	return nil
}
func (d recordingDatagrams) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, context.Cause(ctx)
}

var _ muxsession.DatagramSession = recordingDatagrams{}

type congestedBatch struct {
	recordingDatagrams
	calls int
}

func (b *congestedBatch) SendDatagrams(ctx context.Context, packets [][]byte) (int, error) {
	b.calls++
	if b.calls == 1 {
		return 0, muxsession.ErrDatagramCongestion
	}
	for i, p := range packets {
		if err := b.SendDatagram(ctx, p); err != nil {
			return i, err
		}
	}
	return len(packets), nil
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

func (b *failingBatch) SendDatagrams(ctx context.Context, packets [][]byte) (int, error) {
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
		p := &path{carrier: slot, revision: slot.Generation(), queue: make(chan queuedFrame, 2)}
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
	e := &Endpoint{binding: testBinding(1), bindingActive: true, input: make(chan queuedPacket)}
	e.config.Key[0] = 1
	e.config.ObservePacket = func(event PacketEvent) { events = append(events, event) }
	p := &path{carrier: slot, queue: make(chan queuedFrame)}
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
		{RelayWSS, Attempted, packet.Kind, 1000},
		{RelayWSS, SendDropped, packet.Kind, 1000},
		{RelayWSS, ReceiveDropped, packet.Kind, 1200},
		{RelayUDP, Attempted, packet.Kind, 200},
		{RelayUDP, SendDropped, packet.Kind, 200},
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

func (b *retiringBatch) SendDatagrams(ctx context.Context, packets [][]byte) (int, error) {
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
			if err := d.SendBefore(ctx, frame, DatagramEnvelope{}, until, nil); err != nil {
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

type stalledDatagrams struct {
	started chan struct{}
	once    sync.Once
}

func (*stalledDatagrams) SupportsDatagrams() bool { return true }
func (d *stalledDatagrams) SendDatagram(ctx context.Context, _ []byte) error {
	d.once.Do(func() { close(d.started) })
	<-ctx.Done()
	return context.Cause(ctx)
}
func (*stalledDatagrams) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, context.Cause(ctx)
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

func TestPeerSharedDatagramsRoundRobinAndQueueBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	recorder := recordingDatagrams{sent: make(chan []byte, sharedGlobalQueue)}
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
			return d.SendBefore(t.Context(), frame, DatagramEnvelope{}, now.Add(time.Second), nil)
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
