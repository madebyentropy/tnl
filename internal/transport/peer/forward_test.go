package peer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// pause either before submission or after the real stream committed the
// length. cancellation and the original deadline still interrupt the body.
type pausedFrameConn struct {
	net.Conn
	armed            atomic.Bool
	before           bool
	entered, release chan struct{}
	deadline         deadline
}

func (c *pausedFrameConn) SetWriteDeadline(at time.Time) error {
	c.deadline.set(at)
	if c.before && c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.release
	}
	return c.Conn.SetWriteDeadline(at)
}

func (c *pausedFrameConn) Write(b []byte) (int, error) {
	if !c.armed.CompareAndSwap(true, false) {
		return c.Conn.Write(b)
	}
	n, err := c.Conn.Write(b[:2])
	if err != nil || n != 2 {
		return n, err
	}
	close(c.entered)
	for {
		timer, changed := c.deadline.wait()
		select {
		case <-c.release:
			timer.Stop()
			body, err := c.Conn.Write(b[n:])
			return n + body, err
		case <-changed:
			timer.Stop()
		case <-timer.C:
			return n, os.ErrDeadlineExceeded
		}
	}
}

func forwardPublisherPair(t *testing.T, ctx context.Context, tcp bool, connector *CarrierSlot) (*ForwardingRegistration, Carrier, PairBinding) {
	t.Helper()
	serverTLS, clientTLS := peerTLS(t)
	var left, right muxsession.Session
	if tcp {
		left, right = sharedTLSPair(t, ctx, serverTLS, clientTLS)
	} else {
		left, right = sharedQUICPair(t, ctx, serverTLS, clientTLS)
	}
	relay, err := NewSharedSession(ctx, left)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := NewSharedSession(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close(); _ = publisher.Close() })
	a, b := sharedBinding(t, 1, RelayA)
	if rejected, err := relay.RegisterForwarding(a, true, nil); rejected != nil || !errors.Is(err, ErrConfiguration) {
		t.Fatal("forwarding registration accepted an unbound destination", err)
	}
	out, err := relay.RegisterForwarding(a, true, connector)
	if err != nil {
		t.Fatal(err)
	}
	in, err := publisher.Register(b, false)
	if err != nil {
		t.Fatal(err)
	}
	return out, in, a
}

func TestPeerForwardReplacementFinishesEnteredPublisherFrame(t *testing.T) {
	for _, boundary := range []string{"before", "complete", "deadline", "authority"} {
		t.Run(boundary, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			source := NewCarrierSlot()
			output, receiver, binding := forwardPublisherPair(t, ctx, true, source)
			frame := func(seq uint64) []byte {
				return signedPacket(t, binding, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: seq, Total: 1, Payload: []byte{byte(seq)}})
			}
			// introduce and retain the exact publisher registration and stream.
			if err := output.toPublisher.stream.Send(ctx, frame(1)); err != nil {
				t.Fatal(err)
			}
			if _, err := receiver.Receive(ctx); err != nil {
				t.Fatal(err)
			}
			live := output.toPublisher.stream.live
			paused := &pausedFrameConn{Conn: live.Conn, before: boundary == "before", entered: make(chan struct{}), release: make(chan struct{}), deadline: deadline{changed: make(chan struct{})}}
			paused.armed.Store(true)
			live.Conn = paused
			release := sync.OnceFunc(func() { close(paused.release) })
			defer release()
			old, sender := memoryPair()
			defer sender.Close()
			if err := source.Install(old); err != nil {
				t.Fatal(err)
			}
			life, retire := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- output.ForwardToPublisher(life) }()
			defer func() { release(); retire(); _ = source.Close() }()
			if err := sender.Send(ctx, frame(42)); err != nil {
				t.Fatal(err)
			}
			awaitEndpointSignal(t, ctx, paused.entered)
			next, successor := memoryPair()
			defer successor.Close()
			installed := make(chan error, 1)
			go func() { installed <- source.Install(next) }()
			awaitEndpointSignal(t, ctx, old.stop)
			if boundary == "authority" {
				retire()
			}
			if boundary == "deadline" || boundary == "authority" {
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("partial frame failure was suppressed")
					}
				case <-ctx.Done():
					t.Fatal("partial write did not honor its original bound")
				}
				if err := <-installed; err != nil {
					t.Fatal(err)
				}
				// the bridge owner retires this publisher leg on any failed write;
				// it never dispatches another frame into the incomplete record.
				_ = output.Close()
				if _, err := receiver.Receive(ctx); err == nil {
					t.Fatal("partial frame escaped")
				}
				return
			}
			select {
			case err := <-installed:
				t.Fatal("handoff interrupted an entered publisher frame", err)
			default:
			}
			release()
			if err := <-installed; err != nil {
				t.Fatal(err)
			}
			if !paused.before {
				if got, err := receiver.Receive(ctx); err != nil || !bytes.Equal(got, frame(42)) {
					t.Fatal("committed frame did not finish", err)
				}
			}
			if err := successor.Send(ctx, frame(42)); err != nil {
				t.Fatal(err)
			}
			if err := successor.Send(ctx, frame(43)); err != nil {
				t.Fatal(err)
			}
			if got, err := receiver.Receive(ctx); err != nil || !bytes.Equal(got, frame(43)) {
				t.Fatal("retained stream lost framing or replay history", err)
			}
			if output.toPublisher.stream.live != live {
				t.Fatal("reopened publisher stream")
			}
			retire()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("forwarder did not join")
			}
		})
	}
}

type recordedFrameWrites struct {
	net.Conn
	writes [][]byte
	short  bool
}

func (w *recordedFrameWrites) Write(b []byte) (int, error) {
	if w.short {
		b = b[:len(b)-1]
	}
	w.writes = append(w.writes, bytes.Clone(b))
	return len(b), nil
}

func TestPeerForwardUDPToWSSKeepsReadyOrderAndSource(t *testing.T) {
	for _, phase := range []string{"complete", "retire", "revoke", "short", "deadline"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				slot := NewCarrierSlot()
				defer slot.Close()
				left, right := sharedBinding(t, 1, RelayA)
				in := admissionDatagrams{in: make(chan []byte, directBurst)}
				reader, err := NewSharedDatagrams(ctx, in)
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
				source, err := reader.Register(right)
				if err != nil {
					t.Fatal(err)
				}
				if err := slot.Install(source); err != nil {
					t.Fatal(err)
				}
				local, remote := net.Pipe()
				defer local.Close()
				defer remote.Close()
				w := &recordedFrameWrites{Conn: local, short: phase == "short"}
				paused := &pausedFrameConn{Conn: w, before: phase != "deadline", entered: make(chan struct{}), release: make(chan struct{}), deadline: deadline{changed: make(chan struct{})}}
				paused.armed.Store(phase == "retire" || phase == "revoke" || phase == "deadline")
				var events [SendDropped + 1]int
				var revoked bool
				left.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return !revoked || p.Sequence != 2 }
				left.ObservePacket = func(e PacketEvent) { events[e.Stage]++ }
				pair := &StreamPair{binding: left, auth: tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, left.Key), done: make(chan struct{})}
				pair.owner = &SharedStreams{ctx: ctx, pairs: map[[16]byte]*StreamPair{left.Delivery.Pair: pair}}
				pair.active = &SharedStreamCarrier{StreamCarrier: &StreamCarrier{Conn: paused}, pair: pair}
				carrier := pair.Carrier(false)
				carrier.live = pair.active
				close(carrier.ready)
				bridge := newForwardingRegistration(carrier, slot, false)
				udp := tunnelv1.NewRelayDatagramAuth(left.Key)
				var want [][]byte
				sign := tunnelv1.NewPeerPacketAuth(left.Key).WithWholeRelay()
				for i, kind := range []tunnelv1.PeerPacketKind{tunnelv1.PeerData, tunnelv1.PeerData, tunnelv1.PeerProbe, tunnelv1.PeerProbe, tunnelv1.PeerData, tunnelv1.PeerData} {
					data := bytes.Repeat([]byte{byte(i)}, 16)
					if i == 3 {
						data = make([]byte, tunnelv1.MaxPeerPacketBytes)
					}
					frame, err := sign.Sign(tunnelv1.PeerPacket{BindingGeneration: 1, Kind: kind, Sequence: uint64(i + 1), Total: uint16(len(data)), Payload: data})
					if err != nil {
						t.Fatal(err)
					}
					b, err := udp.Seal(left.Delivery, frame)
					if err != nil {
						t.Fatal(err)
					}
					if i != 3 {
						want = append(want, frame)
					}
					in.in <- b
				}
				synctest.Wait()
				start := time.Now()
				done := make(chan error, 1)
				go func() { done <- bridge.ForwardToPublisher(ctx) }()
				switch phase {
				case "short":
					if err := <-done; !errors.Is(err, io.ErrShortWrite) || len(w.writes) != 1 || events[Submitted] != 1 || events[SendDropped] != 1 {
						t.Fatal("wrong partial prefix or continued after a short write", err, events)
					}
					return
				case "deadline":
					if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != time.Second || len(w.writes) != 1 || events[SendDropped] != 2 {
						t.Fatal("partial burst escaped its original deadline", err, events)
					}
					return
				case "revoke":
					<-paused.entered
					revoked = true
					close(paused.release)
				case "retire":
					<-paused.entered
					installed := make(chan error, 1)
					go func() { installed <- slot.Install(nil) }()
					synctest.Wait()
					close(paused.release)
					if err := <-installed; err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				cancel()
				<-done
				if phase == "retire" {
					if len(w.writes) != 0 || events[Attempted] < 2 || events[SendDropped] != events[Attempted] {
						t.Fatal("retired source escaped into publisher stream", len(w.writes), events)
					}
					return
				}
				counts := []int{2, 1, 2}
				if phase == "revoke" {
					if events[SendDropped] != 2 {
						t.Fatal("revoked burst was not dropped", events)
					}
					counts, want = counts[1:], want[2:]
				}
				if len(w.writes) != len(counts) || events[Submitted] != len(want) {
					t.Fatal("data did not group around the probe", len(w.writes), events)
				}
				for i, count := range counts {
					r := bytes.NewReader(w.writes[i])
					for range count {
						d, frame, err := pair.auth.ReadFrame(r)
						if err != nil || d != left.Delivery || !bytes.Equal(frame, want[0]) {
							t.Fatal("forwarded frame changed", err)
						}
						want = want[1:]
					}
					if r.Len() != 0 {
						t.Fatal("extra forwarded bytes")
					}
				}
			})
		})
	}
}

type heldForwardRead struct {
	forwardingCarrier
	held             atomic.Bool
	entered, release chan struct{}
}

func (c *heldForwardRead) ReceivePackets(ctx context.Context, dst []ForwardDatagram) (int, error) {
	n, err := c.forwardingCarrier.ReceivePackets(ctx, dst[:1])
	if err == nil && c.held.CompareAndSwap(false, true) {
		close(c.entered)
		select {
		case <-c.release:
		case <-ctx.Done():
			dst[0].Release()
			return 0, ctx.Err()
		}
	}
	return n, err
}

type heldForwardClose struct {
	Carrier
	entered, release chan struct{}
}

func (c *heldForwardClose) Close() error { close(c.entered); <-c.release; return c.Carrier.Close() }

func TestPeerForwardFencesAllQueuedPublisherPackets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	destination := NewCarrierSlot()
	defer destination.Close()
	old, remote := memoryPair()
	defer remote.Close()
	heldClose := &heldForwardClose{Carrier: old, entered: make(chan struct{}), release: make(chan struct{})}
	releaseClose := sync.OnceFunc(func() { close(heldClose.release) })
	defer releaseClose()
	if err := destination.Install(heldClose); err != nil {
		t.Fatal(err)
	}
	serverTLS, clientTLS := peerTLS(t)
	left, right := sharedQUICPair(t, ctx, serverTLS, clientTLS)
	owner, err := NewSharedSession(ctx, left)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	remoteOwner, err := NewSharedSession(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	defer remoteOwner.Close()
	a, b := sharedBinding(t, 1, RelayA)
	input, err := owner.RegisterForwarding(a, true, destination)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := remoteOwner.Register(b, false)
	if err != nil {
		t.Fatal(err)
	}
	frame := func(seq uint64) []byte {
		return signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sender: 1, Sequence: seq, Total: 1, Payload: []byte{byte(seq)}})
	}
	sharedInput := input.toPublisher.udp
	waitQueued := func(count int) {
		t.Helper()
		for sharedInput.peer.in.Depth() != count {
			select {
			case <-ctx.Done():
				t.Fatal("input did not reach queue", ctx.Err())
			case <-time.After(time.Millisecond):
			}
		}
	}
	for _, seq := range []uint64{41, 42} {
		if err := sender.Send(ctx, frame(seq)); err != nil {
			t.Fatal(err)
		}
	}
	waitQueued(2)
	held := &heldForwardRead{forwardingCarrier: input.toConnector.source, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(held.release) })
	defer release()
	done := make(chan error, 1)
	input.toConnector.source = held
	go func() { done <- input.ForwardToConnector(ctx) }()
	defer func() { release(); releaseClose(); cancel(); <-done }()
	awaitEndpointSignal(t, ctx, held.entered)
	next, successor := memoryPair()
	defer successor.Close()
	installed := make(chan error, 1)
	go func() { installed <- destination.Install(next) }()
	awaitEndpointSignal(t, ctx, heldClose.entered)
	// admitted during the removal/install gap must also remain fenced.
	if err := sender.Send(ctx, frame(43)); err != nil {
		t.Fatal(err)
	}
	waitQueued(2)
	releaseClose()
	if err := <-installed; err != nil {
		t.Fatal(err)
	}
	release()
	if err := sender.Send(ctx, frame(44)); err != nil {
		t.Fatal(err)
	}
	got, err := successor.Receive(ctx)
	if err != nil || !bytes.Equal(got, frame(44)) {
		t.Fatal("pre-install packet acquired successor generation", err)
	}
	quiet, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	if _, err := successor.Receive(quiet); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("extra queued packet escaped", err)
	}
}

func TestPeerForwardPublisherReplaySpansDestinationReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slot := NewCarrierSlot()
		defer slot.Close()
		a, b := sharedBinding(t, 1, RelayB)
		input := admissionDatagrams{in: make(chan []byte, 4)}
		reader, err := NewSharedDatagrams(t.Context(), input)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		src, err := reader.register(a, slot)
		if err != nil {
			t.Fatal(err)
		}
		auth := tunnelv1.NewRelayDatagramAuth(b.Key)
		data := make([]byte, tunnelv1.MaxPeerPacketBytes)
		push := func(seq uint64, fragment uint8) {
			t.Helper()
			payload := data[:tunnelv1.PeerFragmentBytes]
			if fragment == 1 {
				payload = data[tunnelv1.PeerFragmentBytes:]
			}
			raw := signedPacket(t, b, tunnelv1.PeerPacket{Sender: b.Role, Path: b.Path, Kind: tunnelv1.PeerData,
				Sequence: seq, Total: uint16(len(data)), Fragment: fragment, Payload: payload})
			frame, err := auth.Seal(b.Delivery, raw)
			if err != nil {
				t.Fatal(err)
			}
			input.in <- frame
		}
		install := func() carrierRevision {
			local, remote := memoryPair()
			t.Cleanup(func() { _ = remote.Close() })
			if err := slot.Install(local); err != nil {
				t.Fatal(err)
			}
			return slot.Generation()
		}
		first := install()
		push(1, 0)
		synctest.Wait()
		next := install()
		push(1, 1)
		push(1, 0)
		push(2, 1)
		push(2, 0)
		synctest.Wait()
		var frames [5]ForwardDatagram
		n, err := src.ReceivePackets(t.Context(), frames[:])
		defer releaseDatagrams(frames[:n])
		if err != nil || n != 3 || frames[0].revision != first || frames[0].packet.Sequence != 1 ||
			frames[1].revision != next || frames[2].revision != next || frames[1].packet.Sequence != 2 || frames[2].packet.Sequence != 2 {
			t.Fatal("destination replacement admitted a previous sequence or changed an admission stamp", n, err)
		}
	})
}

func TestPeerForwardReplacementCannotCompleteOldFragments(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		t.Run(map[bool]string{false: "quic", true: "wss"}[tcp], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			source := NewCarrierSlot()
			defer source.Close()
			output, receiver, binding := forwardPublisherPair(t, ctx, tcp, source)
			old, sender := memoryPair()
			defer sender.Close()
			if err := source.Install(old); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- output.ForwardToPublisher(ctx) }()
			defer func() { cancel(); _ = source.Close(); <-done }()
			data := bytes.Repeat([]byte{7}, tunnelv1.MaxPeerPacketBytes)
			frame := func(seq uint64, part uint8) []byte {
				payload := data[:tunnelv1.PeerFragmentBytes]
				if part == 1 {
					payload = data[tunnelv1.PeerFragmentBytes:]
				}
				return signedPacket(t, binding, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: seq, Fragment: part, Total: uint16(len(data)), Payload: payload})
			}
			if err := sender.Send(ctx, frame(42, 0)); err != nil {
				t.Fatal(err)
			}
			got, err := receiver.Receive(ctx)
			if err != nil {
				t.Fatal(err)
			}
			packet, err := tunnelv1.ParsePeerPacket(got)
			if err != nil {
				t.Fatal(err)
			}
			endpoint := &Endpoint{input: testInput(packetQueue)}
			path := &path{carrier: receiver}
			endpoint.assemble(path, packet, carrierRevision{})
			next, successor := memoryPair()
			defer successor.Close()
			if err := source.Install(next); err != nil {
				t.Fatal(err)
			}
			for _, f := range [][]byte{frame(42, 1), frame(42, 0), frame(43, 1), frame(43, 0)} {
				if err := successor.Send(ctx, f); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				got, err := receiver.Receive(ctx)
				if err != nil {
					t.Fatal(err)
				}
				packet, err := tunnelv1.ParsePeerPacket(got)
				if err != nil || packet.Sequence != 43 {
					t.Fatal("old sequence crossed the handoff", packet.Sequence, err)
				}
				endpoint.assemble(path, packet, carrierRevision{})
			}
			if endpoint.input.Depth() != 1 {
				t.Fatal("mixed fragments or lost fresh packet")
			}
			if got := endpoint.popInput(); !bytes.Equal(got.data, data) {
				t.Fatal("fresh fragments did not assemble")
			}
		})
	}
}

func TestPeerForwardReplacementFencesQueuedPublisherDatagrams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		slot := NewCarrierSlot()
		defer slot.Close()
		left, right := sharedBinding(t, 1, RelayA)
		in := admissionDatagrams{in: make(chan []byte, 2)}
		source, err := NewSharedDatagrams(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		c, err := source.Register(right)
		if err != nil {
			t.Fatal(err)
		}
		if err := slot.Install(c); err != nil {
			t.Fatal(err)
		}
		wire := &splitBatch{entered: make(chan struct{}), resume: make(chan struct{})}
		dest, err := NewSharedDatagrams(ctx, wire)
		if err != nil {
			t.Fatal(err)
		}
		defer dest.Close()
		var submitted, dropped atomic.Int32
		left.ObservePacket = func(e PacketEvent) {
			switch e.Stage {
			case Submitted:
				submitted.Add(1)
			case SendDropped:
				dropped.Add(1)
			}
		}
		publisher, err := dest.register(left, slot)
		if err != nil {
			t.Fatal(err)
		}
		bridge := newForwardingRegistration(publisher, slot, false)
		defer bridge.Close()
		auth := tunnelv1.NewRelayDatagramAuth(left.Key)
		for seq := range 2 {
			raw := signedPacket(t, left, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(seq + 1), Total: 1, Payload: []byte{1}})
			packet, err := auth.Seal(left.Delivery, raw)
			if err != nil {
				t.Fatal(err)
			}
			in.in <- packet
		}
		synctest.Wait()
		done := make(chan error, 1)
		go func() { done <- bridge.ForwardToPublisher(ctx) }()
		<-wire.entered
		next, remote := memoryPair()
		defer remote.Close()
		if err := slot.Install(next); err != nil {
			t.Fatal(err)
		}
		close(wire.resume)
		synctest.Wait()
		if submitted.Load() != 1 || dropped.Load() != 1 || len(done) != 0 || dest.ctx.Err() != nil {
			t.Fatal("source replacement replayed work or retired the publisher", submitted.Load(), dropped.Load())
		}
		cancel()
		<-done
	})
}

func verifiedForwardPair(t *testing.T, sender, receiver PairBinding) (Carrier, [2]ForwardDatagram) {
	t.Helper()
	in := admissionDatagrams{in: make(chan []byte, 2)}
	reader, err := NewSharedDatagrams(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	})
	src, err := reader.register(receiver, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := tunnelv1.NewRelayDatagramAuth(sender.Key)
	for seq := range 2 {
		raw := signedPacket(t, sender, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sender: sender.Role, Path: sender.Path,
			Sequence: uint64(seq + 1), Total: 1, Payload: []byte{byte(seq)}})
		record, err := auth.Seal(sender.Delivery, raw)
		if err != nil {
			t.Fatal(err)
		}
		in.in <- record
	}
	synctest.Wait()
	var frames [2]ForwardDatagram
	if n, err := src.ReceivePackets(t.Context(), frames[:]); n != 2 || err != nil {
		t.Fatal("missing verified input", n, err)
	}
	return src, frames
}

func TestPeerForwardUDPRechecksSourceAfterPhysicalPrefix(t *testing.T) {
	for _, cut := range []string{"revoke", "remove", "shared grant", "distinct grants", "live"} {
		t.Run(cut, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				left, right := sharedBinding(t, 1, RelayA)
				var revoked atomic.Bool
				admit := func(tunnelv1.PeerPacket) bool { return !revoked.Load() }
				switch cut {
				case "shared grant":
					right.grant = &servicePacketGrant{admit}
					left.grant = right.grant
				case "distinct grants":
					right.grant = &servicePacketGrant{admit}
					left.grant = &servicePacketGrant{func(tunnelv1.PeerPacket) bool { return true }}
				default:
					right.AdmitPacket = admit
				}
				src, frames := verifiedForwardPair(t, left, right)
				defer releaseDatagrams(frames[:])
				wire := &splitBatch{entered: make(chan struct{}), resume: make(chan struct{})}
				writer, err := NewSharedDatagrams(ctx, wire)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Close()
				var counts [SendDropped + 1]atomic.Int32
				left.ObservePacket = func(e PacketEvent) { counts[e.Stage].Add(1) }
				out, err := writer.Register(left)
				if err != nil {
					t.Fatal(err)
				}
				dest := out.(*SharedDatagramCarrier)
				if err := dest.SendPacketsBefore(ctx, frames[:], time.Now().Add(time.Second), nil); err != nil {
					t.Fatal(err)
				}
				<-wire.entered
				switch cut {
				case "revoke", "shared grant", "distinct grants":
					revoked.Store(true)
				case "remove":
					if err := src.Close(); err != nil {
						t.Fatal(err)
					}
				}
				close(wire.resume)
				want := int32(1)
				if cut == "live" {
					want = 2
				}
				if err := dest.flush(ctx); err != nil || counts[Attempted].Load() != 2 || counts[Submitted].Load() != want || counts[SendDropped].Load() != 2-want {
					t.Fatal("source change escaped or replayed a physical prefix", err, counts[Submitted].Load(), counts[SendDropped].Load())
				}
			})
		})
	}
}

func TestPeerForwardReadyPacketsKeepDirectionAndAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		slot := NewCarrierSlot()
		defer slot.Close()
		left, right := sharedBinding(t, 1, RelayA)
		var wires [2]admissionDatagrams
		var bridge *ForwardingRegistration
		for side, binding := range []PairBinding{right, left} {
			wires[side] = admissionDatagrams{recordingDatagrams{make(chan []byte, 8)}, make(chan []byte, 8)}
			s, err := NewSharedDatagrams(ctx, wires[side])
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			binding.AdmitPacket = func(p tunnelv1.PeerPacket) bool {
				return p.Sender != binding.Role || p.Sequence != 2
			}
			if side == 0 {
				d, err := s.Register(binding)
				if err != nil {
					t.Fatal(err)
				}
				if err := slot.Install(d); err != nil {
					t.Fatal(err)
				}
			} else {
				publisher, err := s.register(binding, slot)
				if err != nil {
					t.Fatal(err)
				}
				bridge = newForwardingRegistration(publisher, slot, false)
				defer bridge.Close()
			}
		}
		auth := tunnelv1.NewRelayDatagramAuth(left.Key)
		for side, b := range []PairBinding{left, right} {
			for _, seq := range []uint64{1, 2, 3, 3, 4} {
				raw := signedPacket(t, b, tunnelv1.PeerPacket{Sender: b.Role, Kind: tunnelv1.PeerData, Sequence: seq, Total: 1, Payload: []byte{byte(seq)}})
				frame, err := auth.Seal(b.Delivery, raw)
				if err != nil {
					t.Fatal(err)
				}
				wires[side].in <- frame
			}
		}
		synctest.Wait()
		done := make(chan error, 2)
		go func() { done <- bridge.ForwardToPublisher(ctx) }()
		go func() { done <- bridge.ForwardToConnector(ctx) }()
		synctest.Wait()
		cancel()
		for range 2 {
			<-done
		}
		for side, wire := range wires {
			if len(wire.sent) != 3 {
				t.Fatal("lost, unauthorized or repeated packet", side, len(wire.sent))
			}
			for _, seq := range []uint64{1, 3, 4} {
				_, raw, err := auth.Open(<-wire.sent)
				p, parseErr := tunnelv1.ParseRelayPeerPacket(raw)
				if err != nil || parseErr != nil || p.Sequence != seq || p.Sender != uint8(1-side) {
					t.Fatal("wrong forwarded record", side, seq, err, parseErr)
				}
			}
		}
	})
}

func TestPeerForwardRegistrationBindsBothDirections(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		t.Run(map[bool]string{false: "quic", true: "wss"}[tcp], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			connector := NewCarrierSlot()
			defer connector.Close()
			registration, publisher, binding := forwardPublisherPair(t, ctx, tcp, connector)
			carrier, client := memoryPair()
			defer client.Close()
			if err := connector.Install(carrier); err != nil {
				t.Fatal(err)
			}
			life, retire := context.WithCancel(ctx)
			done := make(chan error, 2)
			go func() { done <- registration.ForwardToPublisher(life) }()
			go func() { done <- registration.ForwardToConnector(life) }()
			defer func() {
				retire()
				_ = connector.Close()
				_ = registration.Close()
				for range 2 {
					select {
					case err := <-done:
						if err == nil {
							t.Error("forwarder lost shutdown error")
						}
					case <-ctx.Done():
						t.Error("forwarding registration did not join", ctx.Err())
					}
				}
			}()
			frame := func(sender uint8, sequence uint64) []byte {
				return signedPacket(t, binding, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sender: sender, Sequence: sequence, Total: 1, Payload: []byte{byte(sequence)}})
			}
			// a 1200-byte management QUIC limit must not constrain UDP.
			// a WSS leg declines the challenge without losing the next frame.
			probe, err := tunnelv1.NewPeerPacketAuth([32]byte{17}).WithWholeRelay().Sign(tunnelv1.PeerPacket{
				BindingGeneration: binding.Delivery.Generation, Kind: tunnelv1.PeerProbe, Sequence: 40,
				Total: tunnelv1.MaxPeerPacketBytes, Payload: make([]byte, tunnelv1.MaxPeerPacketBytes),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Send(ctx, probe); err != nil {
				t.Fatal(err)
			}
			if !tcp {
				if got, err := publisher.Receive(ctx); err != nil || !bytes.Equal(got, probe) {
					t.Fatal("protected UDP lost full-size challenge", err)
				}
			}
			if err := client.Send(ctx, frame(0, 41)); err != nil {
				t.Fatal(err)
			}
			if got, err := publisher.Receive(ctx); err != nil || !bytes.Equal(got, frame(0, 41)) {
				t.Fatal("bound publisher direction failed", err)
			}
			if err := publisher.Send(ctx, frame(1, 41)); err != nil {
				t.Fatal(err)
			}
			if got, err := client.Receive(ctx); err != nil || !bytes.Equal(got, frame(1, 41)) {
				t.Fatal("bound connector direction failed", err)
			}
			next, successor := memoryPair()
			defer successor.Close()
			if err := connector.Install(next); err != nil {
				t.Fatal(err)
			}
			for _, sequence := range []uint64{41, 42} {
				if err := successor.Send(ctx, frame(0, sequence)); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := publisher.Receive(ctx); err != nil || !bytes.Equal(got, frame(0, 42)) {
				t.Fatal("bound registration reset publisher replay history", err)
			}
			// a framed read already waiting at removal keeps its old stamp and
			// may drop the first reply. the next read must use the successor.
			for _, sequence := range []uint64{42, 43} {
				if err := publisher.Send(ctx, frame(1, sequence)); err != nil {
					t.Fatal(err)
				}
			}
			for {
				got, err := successor.Receive(ctx)
				if err != nil {
					t.Fatal("bound registration did not follow replacement", err)
				}
				if bytes.Equal(got, frame(1, 43)) {
					break
				}
				if !bytes.Equal(got, frame(1, 42)) {
					t.Fatal("bound registration delivered a stale reply")
				}
			}
		})
	}
}
