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
)

type limitedStreamWrite struct {
	net.Conn
	limit int
	calls int
	got   []byte
	err   error
}

func (w *limitedStreamWrite) Write(b []byte) (int, error) {
	w.calls++
	w.got = append(w.got, b[:min(len(b), w.limit)]...)
	return len(w.got), w.err
}

func TestSharedStreamBurstChecksEachFrameAndCountsOnlyCompleteWrites(t *testing.T) {
	b, _ := sharedBinding(t, 1, RelayA)
	b.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return p.Sequence != 2 }
	var frames [3]queuedFrame
	for i := range frames {
		frames[i].data = signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1),
			Total: uint16(i + 1), Payload: bytes.Repeat([]byte{byte(i)}, i+1)})
	}
	auth := tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, b.Key)
	var wire bytes.Buffer
	for _, i := range []int{0, 2} {
		sealed, err := auth.Seal(b.Delivery, frames[i].data)
		if err != nil {
			t.Fatal(err)
		}
		if err := auth.WriteFrame(&wire, sealed); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name       string
		short      int
		writeErr   error
		wantErr    error
		sent, lost int
	}{
		{"complete", 0, nil, nil, 4, 0},
		{"partial", 1, nil, io.ErrShortWrite, 1, 3},
		{"failed", 1, io.ErrClosedPipe, io.ErrClosedPipe, 1, 3},
		{"accepted with error", 0, io.ErrClosedPipe, io.ErrClosedPipe, 4, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			writer := &limitedStreamWrite{Conn: local, limit: wire.Len() - tc.short, err: tc.writeErr}
			var counts [5]int
			b.ObservePacket = func(e PacketEvent) {
				if e.Carrier != RelayWSS || e.Kind != tunnelv1.PeerData {
					t.Fatal("wrong carrier observation", e)
				}
				counts[e.Stage] += e.Bytes
			}
			pair := &StreamPair{binding: b, auth: auth, done: make(chan struct{})}
			pair.owner = &SharedStreams{ctx: t.Context(), pairs: map[[16]byte]*StreamPair{b.Delivery.Pair: pair}}
			pair.active = &SharedStreamCarrier{StreamCarrier: &StreamCarrier{Conn: writer}, pair: pair}
			carrier := pair.Carrier(false)
			carrier.live = pair.active
			close(carrier.ready)
			n, err := carrier.sendPackets(t.Context(), frames[:])
			if !errors.Is(err, tc.wantErr) || n != 2-tc.short || writer.calls != 1 || !bytes.Equal(writer.got, wire.Bytes()[:writer.limit]) {
				t.Fatal("wrong authenticated prefix or replayed write", n, writer.calls, err)
			}
			if counts[Attempted] != 4 || counts[Submitted] != tc.sent || counts[SendDropped] != tc.lost {
				t.Fatal("partial write charged the wrong frames", counts)
			}
		})
	}
}

type streamDeadlineHook struct {
	*limitedStreamWrite
	installed func()
}

func (w *streamDeadlineHook) SetWriteDeadline(until time.Time) error {
	err := w.Conn.SetWriteDeadline(until)
	w.installed()
	return err
}

func TestSharedStreamRechecksPreparedWrite(t *testing.T) {
	for _, change := range []string{"suspend", "revoke", "replace", "expired"} {
		t.Run(change, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			b, _ := sharedBinding(t, 1, RelayA)
			denied := false
			b.AdmitPacket = func(p tunnelv1.PeerPacket) bool { return !denied || p.Sequence != 2 }
			var counts [SendDropped + 1]int
			b.ObservePacket = func(e PacketEvent) { counts[e.Stage]++ }
			e := &Endpoint{ctx: t.Context(), bindingActive: true}
			slot := NewCarrierSlot()
			if err := slot.Install(&StreamCarrier{Conn: local}); err != nil {
				t.Fatal(err)
			}
			defer slot.Close()
			write := &streamDeadlineHook{limitedStreamWrite: &limitedStreamWrite{Conn: local, limit: 4096}}
			write.installed = func() {
				switch change {
				case "suspend":
					e.SuspendBinding()
				case "revoke":
					denied = true
				case "replace":
					if err := slot.Install(nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			p := &StreamPair{binding: b, auth: tunnelv1.NewPeerDeliveryAuth(tunnelv1.PeerDeliveryStream, b.Key)}
			p.owner = &SharedStreams{ctx: t.Context(), pairs: map[[16]byte]*StreamPair{b.Delivery.Pair: p}}
			p.active = &SharedStreamCarrier{StreamCarrier: &StreamCarrier{Conn: write}, pair: p}
			var frames [2]queuedFrame
			for i := range frames {
				data := signedPacket(t, b, tunnelv1.PeerPacket{Kind: tunnelv1.PeerData, Sequence: uint64(i + 1), Total: 1, Payload: []byte{1}})
				frames[i] = queuedFrame{data: data, kind: tunnelv1.PeerData, revision: slot.Generation()}
			}
			until, want := time.Now().Add(time.Second), ErrFrameDropped
			if change == "expired" {
				// the underlying writer ignores deadlines. refuse before calling it.
				until, want = time.Now().Add(-time.Second), context.DeadlineExceeded
			}
			n, err := p.active.sendPackets(t.Context(), frames[:], endpointWrite{endpoint: e, until: until})
			if err != want || n != 0 || write.calls != 0 || counts[Attempted] != 2 || counts[Submitted] != 0 || counts[SendDropped] != 2 {
				t.Fatal("prepared frames escaped a late refusal", n, err, write.calls, counts)
			}
		})
	}
}

type blockedEndpointStream struct {
	net.Conn
	writes int
	join   chan struct{}
}

func (w *blockedEndpointStream) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == 1 {
		return len(p), nil
	}
	return w.Conn.Write(p)
}

func (w *blockedEndpointStream) SetDeadline(until time.Time) error {
	err := w.Conn.SetDeadline(until)
	if !until.After(time.Now()) {
		<-w.join
	}
	return err
}

func TestEndpointStreamWriterInterruptsAndJoins(t *testing.T) {
	for _, cause := range []string{"retire", "endpoint", "deadline"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				e := &Endpoint{ctx: ctx, bindingActive: true}
				live, conn, _ := readyStreamPair(t, nil)
				writer := &blockedEndpointStream{Conn: conn, join: make(chan struct{})}
				live.Conn = writer
				stream := live.pair.Carrier(false)
				stream.live = live
				close(stream.ready)
				// keep physical close from waking the write. the slot and endpoint
				// must each interrupt it independently, even on a subsequent turn.
				physical := make(chan struct{})
				slot := NewCarrierSlot()
				if err := slot.Install(WithCarrierClose(stream, func() error {
					<-physical
					return conn.Close()
				})); err != nil {
					t.Fatal(err)
				}
				revision := slot.Generation()
				send := func(seq uint64, timeout time.Duration) <-chan error {
					carrier, err := slot.enter(ctx, revision)
					if err != nil || carrier == nil {
						t.Fatal("enter stream", err)
					}
					frame := signedPacket(t, live.pair.binding, tunnelv1.PeerPacket{
						Kind: tunnelv1.PeerData, Sender: live.pair.binding.Role, Sequence: seq, Total: 1, Payload: []byte{1},
					})
					result := make(chan error, 1)
					go func() {
						frames := []queuedFrame{{data: frame, kind: tunnelv1.PeerData, revision: revision}}
						n, err := carrier.sendStream(e, stream, frames, time.Now().Add(timeout))
						if (n == 1) != (err == nil) {
							t.Error("wrong submitted prefix", n, err)
						}
						result <- err
						slot.finishSend(revision, carrier, err)
					}()
					return result
				}
				if err := <-send(1, time.Hour); err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				result := send(2, time.Second)
				synctest.Wait()
				if writer.writes != 2 {
					t.Fatal("second write did not enter")
				}
				switch cause {
				case "retire":
					if _, err := slot.Retire(); err != nil {
						t.Fatal(err)
					}
				case "endpoint":
					cancel()
				}
				if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("blocked write was not interrupted", err)
				}
				var want time.Duration
				if cause == "deadline" {
					want = time.Second
				}
				if elapsed := time.Since(start); elapsed != want {
					t.Fatal("wrong interrupt time", elapsed, want)
				}
				close(physical)
				closed := make(chan error, 1)
				go func() { closed <- slot.Close() }()
				synctest.Wait()
				if cause != "deadline" && len(closed) != 0 {
					t.Fatal("closed before interrupt returned")
				}
				close(writer.join)
				if err := <-closed; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestEndpointStreamReaderInterruptsAndJoins(t *testing.T) {
	for _, cause := range []string{"endpoint", "retire", "before-introduction"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				e := &Endpoint{ctx: ctx}
				live, conn, wire := readyStreamPair(t, nil)
				blocked := &blockedEndpointStream{Conn: conn.Conn, join: make(chan struct{})}
				live.Conn = blocked
				stream := live.pair.Carrier(false)
				live.pair.pending = make(chan *SharedStreamCarrier, 1)
				slot := NewCarrierSlot()
				physical := make(chan struct{})
				if err := slot.Install(WithCarrierClose(stream, func() error {
					<-physical
					return conn.Close()
				})); err != nil {
					t.Fatal(err)
				}
				installed := slot.current
				var frames [1]ForwardDatagram
				if cause != "before-introduction" {
					// let the reader establish the stream before any write.
					live.reader.end = copy(live.reader.buf[:], wire(1))
					live.pair.pending <- live
					n, revision, err := slot.receiveFrames(ctx, slotReader{relay: e}, frames[:])
					if err != nil || n != 1 || revision != slot.Generation() || frames[0].packet.Sequence != 1 {
						t.Fatal("lost the first frame", n, err)
					}
					frames[0].Release()
				}
				result := make(chan error, 1)
				go func() {
					_, _, err := slot.receiveFrames(ctx, slotReader{relay: e}, frames[:])
					result <- err
				}()
				synctest.Wait()
				if cause == "endpoint" {
					cancel()
				} else if _, err := slot.Retire(); err != nil {
					t.Fatal(err)
				}
				// even setup must leave the installation before physical close.
				installed.work.Wait()
				close(physical)
				closed := make(chan error, 1)
				go func() { closed <- slot.Close() }()
				synctest.Wait()
				if cause != "before-introduction" && len(closed) != 0 {
					t.Fatal("retired before joining the read interrupt")
				}
				close(blocked.join)
				if err := <-closed; err != nil {
					t.Fatal(err)
				}
				if err := <-result; err != context.Canceled && err != net.ErrClosed {
					t.Fatal("unexpected read result", err)
				}
			})
		})
	}
}

func TestSharedSessionRegistersAndJoinsWithoutClosingTransport(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		t.Run(map[bool]string{false: "quic", true: "wss"}[tcp], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverTLS, clientTLS := peerTLS(t)
			var left, right muxsession.Session
			if tcp {
				left, right = sharedTLSPair(t, ctx, serverTLS, clientTLS)
			} else {
				left, right = sharedQUICPair(t, ctx, serverTLS, clientTLS)
			}
			a, err := NewSharedSession(ctx, left)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			b, err := NewDispatchedSharedSession(ctx, right)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			accepted := make(chan struct{})
			go func() {
				defer close(accepted)
				if tcp {
					stream, err := right.AcceptStream(ctx)
					if err == nil {
						b.AcceptIntroduction(ctx, stream)
					}
				}
			}()
			outgoing, incoming := sharedBinding(t, 1, RelayB)
			var stages [ReceiveDropped + 1]atomic.Int32
			outgoing.ObservePacket = func(e PacketEvent) {
				if e.Path != RelayB || tcp && e.Carrier != RelayWSS || !tcp && e.Carrier != RelayUDP {
					t.Error("wrong registration observed", e)
				}
				stages[e.Stage].Add(1)
			}
			incoming.ObservePacket = outgoing.ObservePacket
			sender, err := a.Register(outgoing, true)
			if err != nil {
				t.Fatal(err)
			}
			receiver, err := b.Register(incoming, false)
			if err != nil {
				t.Fatal(err)
			}
			frame := signedFrame(t, outgoing)
			if err := sender.Send(ctx, frame); err != nil {
				t.Fatal(err)
			}
			if got, err := receiver.Receive(ctx); err != nil || !bytes.Equal(got, frame) {
				t.Fatal("registered transport lost its frame", err)
			}
			<-accepted
			_ = a.Close()
			_ = b.Close()
			for stage, want := range [ReceiveDropped + 1]int32{Attempted: 1, Submitted: 1, Received: 1} {
				if got := stages[stage].Load(); got != want {
					t.Errorf("stage %d: got %d observations, want %d", stage, got, want)
				}
			}
			if left.Err() != nil || right.Err() != nil {
				t.Fatal("packet cleanup closed its borrowed transport")
			}
			if _, err := a.Register(outgoing, true); err == nil {
				t.Fatal("closed owner accepted a registration")
			}
		})
	}
}

func TestSharedStreamInitiatorReadDoesNotSpendRemoteIntroduction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverTLS, clientTLS := peerTLS(t)
	left, right := sharedTLSPair(t, ctx, serverTLS, clientTLS)
	initiator, err := NewSharedSession(ctx, left)
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Close()
	outgoing, incoming := sharedBinding(t, 1, RelayA)
	sender, err := initiator.Register(outgoing, true)
	if err != nil {
		t.Fatal(err)
	}
	// the remote registration does not exist yet. a passive read must not
	// create a header-only stream, start its introduction deadline, or retire it.
	quiet, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	_, err = sender.Receive(quiet)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("passive preparation did not honor its own deadline", err)
	}
	remote, err := NewSharedSession(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	receiver, err := remote.Register(incoming, false)
	if err != nil {
		t.Fatal(err)
	}
	frame := signedFrame(t, outgoing)
	if err := sender.Send(ctx, frame); err != nil {
		t.Fatal("passive read spent the only introduction", err)
	}
	if got, err := receiver.Receive(ctx); err != nil || !bytes.Equal(got, frame) {
		t.Fatal("first send did not introduce the installed pair", err)
	}
	reply := signedFrame(t, incoming)
	if err := receiver.Send(ctx, reply); err != nil {
		t.Fatal(err)
	}
	if got, err := sender.Receive(ctx); err != nil || !bytes.Equal(got, reply) {
		t.Fatal("introduced stream lost its return direction", err)
	}
	if left.Err() != nil || right.Err() != nil {
		t.Fatal("preparation closed a borrowed outer transport")
	}
}

func TestSharedStreamPassiveProbeDoesNotSpendConnectorStartup(t *testing.T) {
	for _, replaceable := range []bool{false, true} {
		t.Run(map[bool]string{false: "carrier", true: "slot"}[replaceable], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverTLS, clientTLS := peerTLS(t)
			left, right := sharedTLSPair(t, ctx, serverTLS, clientTLS)
			publisher, err := NewSharedSession(ctx, right)
			if err != nil {
				t.Fatal(err)
			}
			defer publisher.Close()
			outgoing, incoming := sharedBinding(t, 1, RelayA)
			passive, err := publisher.Register(incoming, false)
			if err != nil {
				t.Fatal(err)
			}
			var receiver Carrier = passive
			slot := NewCarrierSlot()
			if replaceable {
				if err := slot.Install(passive); err != nil {
					t.Fatal(err)
				}
				receiver = slot
			}
			defer receiver.Close()
			revision := slot.Generation()
			// the publisher can prepare before control lets the connector start
			// its stream. an early probe must drop, not spend a write deadline
			// waiting for that introduction and retire the installed carrier.
			probe := signedFrame(t, incoming)
			write, stop := context.WithTimeout(ctx, 30*time.Millisecond)
			err = receiver.Send(write, probe)
			stop()
			if replaceable && err != nil || !replaceable && err != ErrFrameDropped || slot.Generation() != revision {
				t.Fatal("an early probe retired the passive path", err)
			}
			connector, err := NewSharedSession(ctx, left)
			if err != nil {
				t.Fatal(err)
			}
			defer connector.Close()
			sender, err := connector.Register(outgoing, true)
			if err != nil {
				t.Fatal(err)
			}
			frame := signedFrame(t, outgoing)
			if err := sender.Send(ctx, frame); err != nil {
				t.Fatal(err)
			}
			if got, err := receiver.Receive(ctx); err != nil || !bytes.Equal(got, frame) {
				t.Fatal("delayed connector could not introduce the retained path", err)
			}
			if err := receiver.Send(ctx, probe); err != nil {
				t.Fatal(err)
			}
			if got, err := sender.Receive(ctx); err != nil || !bytes.Equal(got, probe) {
				t.Fatal("retained path lost its return direction", err)
			}
			if left.Err() != nil || right.Err() != nil {
				t.Fatal("packet startup closed a borrowed relay transport")
			}
		})
	}
}

func TestSharedStreamPassiveProbeHonorsCancellationAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverTLS, clientTLS := peerTLS(t)
	_, right := sharedTLSPair(t, ctx, serverTLS, clientTLS)
	owner, err := NewSharedSession(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	_, incoming := sharedBinding(t, 1, RelayA)
	passive, err := owner.Register(incoming, false)
	if err != nil {
		t.Fatal(err)
	}
	frame := signedFrame(t, incoming)
	canceled, stop := context.WithCancel(ctx)
	stop()
	if err := passive.Send(canceled, frame); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled probe was accepted", err)
	}
	if err := passive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := passive.Send(ctx, frame); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed registration accepted a probe", err)
	}
}

func TestSharedStreamPassiveProbeDoesNotWaitForAcceptingReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		pair := &StreamPair{pending: make(chan *SharedStreamCarrier, 1), done: make(chan struct{})}
		passive := pair.Carrier(false)
		readDone := make(chan error, 1)
		go func() {
			_, err := passive.Receive(ctx)
			readDone <- err
		}()
		// the reader now owns the one accept and is waiting for the initiator.
		synctest.Wait()
		write, stop := context.WithTimeout(ctx, 30*time.Millisecond)
		defer stop()
		writeDone := make(chan error, 1)
		go func() { writeDone <- passive.Send(write, nil) }()
		synctest.Wait()
		select {
		case err := <-writeDone:
			if err != ErrFrameDropped {
				t.Error("probe spent its deadline waiting for an introduction", err)
			}
		default:
			t.Error("probe blocked behind the accepting reader")
			cancel()
			<-writeDone
		}
		cancel()
		if err := <-readDone; !errors.Is(err, context.Canceled) {
			t.Fatal("reader did not join cancellation", err)
		}
	})
}
