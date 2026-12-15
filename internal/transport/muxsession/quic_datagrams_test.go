package muxsession

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

func TestRelayUDPPartialBatchNeverReplaysSubmittedPrefix(t *testing.T) {
	for _, stop := range []string{"suffix", "error", "canceled", "congested", "joined", "unsupported", "fallback-canceled", "fallback-error", "ordinary-error", "stalled"} {
		t.Run(stop, func(t *testing.T) {
			config := &quic.Config{EnableDatagrams: true}
			left, right := newQUICPairWithConfig(t, config, config)
			sender := left.(*quicSession).relay
			reader := right.(*quicSession).relay.reader
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			failed := errors.New("socket rejected suffix")
			var seen []byte
			accept := func(packet []byte) {
				payload, err := reader.Open(packet)
				if err != nil || len(payload) != 1 {
					t.Fatal("invalid or repeated record", err)
				}
				seen = append(seen, payload[0])
			}
			socket := &RelaySocket{}
			socket.batch = func(messages []ipv4.Message, flags int) (int, error) {
				if flags != relayBatchFlags || len(messages) != 4-len(seen) {
					t.Fatal("lost nonblocking flags or resubmitted accepted records", flags, len(messages))
				}
				if len(seen) == 2 {
					switch stop {
					case "congested":
						return -1, &net.OpError{Op: "sendmmsg", Err: syscall.EAGAIN}
					case "joined":
						return -1, &net.OpError{Op: "sendmmsg", Err: errors.Join(syscall.ENOBUFS, failed)}
					case "unsupported", "fallback-canceled", "fallback-error":
						return 0, errors.ErrUnsupported
					case "stalled":
						return 0, nil
					}
				}
				for i := range 2 {
					frame := messages[i].Buffers[0]
					accept(frame)
					messages[i].N = len(frame)
				}
				switch stop {
				case "error":
					return 2, failed
				case "canceled":
					cancel()
				}
				return 2, nil
			}
			if stop == "ordinary-error" {
				socket.batch = nil
			}
			socket.write = func(b []byte, _ net.Addr) (int, error) {
				accept(b)
				switch stop {
				case "fallback-error", "ordinary-error":
					return len(b), failed
				case "fallback-canceled":
					cancel()
				case "unsupported":
				default:
					t.Fatal("blocking fallback on a supported socket")
				}
				return len(b), nil
			}
			sender.socket = socket
			sent, err := left.(DatagramBatchSender).SendDatagrams(ctx, [][]byte{{1}, {2}, {3}, {4}})
			want, cause := 4, error(nil)
			switch stop {
			case "error", "joined":
				want, cause = 2, failed
			case "canceled":
				want, cause = 2, context.Canceled
			case "fallback-canceled":
				want, cause = 3, context.Canceled
			case "fallback-error":
				want, cause = 3, failed
			case "ordinary-error":
				want, cause = 1, failed
			case "congested":
				want, cause = 2, ErrDatagramCongestion
			case "stalled":
				want, cause = 2, io.ErrShortWrite
			}
			if sent != want || !errors.Is(err, cause) || !bytes.Equal(seen, []byte{1, 2, 3, 4}[:want]) {
				t.Fatalf("sent=%d seen=%v err=%v", sent, seen, err)
			}
		})
	}
}

func TestRelayUDPSourceAndRegistrationLifetime(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, right := newQUICPairWithConfig(t, config, config)
	client, server := left.(*quicSession).relay, right.(*quicSession).relay
	wire, err := client.writer.Seal(client.wire[:], []byte("current"))
	if err != nil {
		t.Fatal(err)
	}
	source := server.conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	wrong := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), source.Port())
	if !server.socket.Dispatch(wire, wrong) || len(server.in) != 0 {
		t.Fatal("record escaped source fence")
	}
	moved := netip.AddrPortFrom(source.Addr(), source.Port()^1)
	if !server.socket.Dispatch(wire, moved) || len(server.in) != 1 {
		t.Fatal("rejected source advanced replay state")
	}
	if server.conn.RemoteAddr().(*net.UDPAddr).AddrPort() != source {
		t.Fatal("record redirected return traffic before management validated the path")
	}
	if err := right.Close(); err != nil {
		t.Fatal(err)
	}
	server.socket.mu.RLock()
	defer server.socket.mu.RUnlock()
	if len(server.socket.sessions) != 0 {
		t.Fatal("session close did not join registration retirement")
	}
}

func TestRelayUDPOverflowConsumesAuthenticatedRecord(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, right := newQUICPairWithConfig(t, config, config)
	client, server := left.(*quicSession).relay, right.(*quicSession).relay
	source := server.conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	next := func() []byte {
		t.Helper()
		wire, err := client.writer.Seal(client.wire[:], []byte("current"))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	for range cap(server.in) {
		server.socket.Dispatch(next(), source)
	}
	wire := next()
	wire[len(wire)-1] ^= 1
	server.socket.Dispatch(wire, source)
	if len(server.in) != cap(server.in) || server.socket.QueueDrops() != 0 {
		t.Fatal("invalid record charged to the full queue")
	}
	wire[len(wire)-1] ^= 1
	server.socket.Dispatch(wire, source)
	(<-server.in).Release()
	server.socket.Dispatch(wire, source)
	if len(server.in) != cap(server.in)-1 || server.socket.QueueDrops() != 1 {
		t.Fatal("overflowed record reentered the queue or lost its drop count")
	}
	server.socket.Dispatch(next(), source)
	if len(server.in) != cap(server.in) {
		t.Fatal("overflow blocked a fresh record")
	}
}

func TestQUICDatagramSenderCancellationKeepsOneSessionWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lifetime, stop := context.WithCancel(t.Context())
		defer stop()
		started, release := make(chan struct{}), make(chan struct{})
		observed := make(chan []byte, 2)
		var calls atomic.Int32
		sender := newQUICDatagramSender(lifetime, func(ctx context.Context, packet []byte) error {
			if calls.Add(1) == 1 {
				close(started)
				<-release
				if context.Cause(ctx) == nil {
					t.Error("physical sender lost borrower cancellation")
				}
			}
			observed <- bytes.Clone(packet)
			return nil
		})
		packet := []byte("first")
		call, cancel := context.WithCancelCause(t.Context())
		denied := errors.New("packet owner stopped")
		result := make(chan error, 1)
		go func() { result <- sender.send(call, packet) }()
		<-started
		cancel(denied)
		if err := <-result; !errors.Is(err, denied) {
			t.Fatal("borrower cancellation did not release blocked send", err)
		}
		packet[0] = 'x'
		// the blocked library call belongs to the session, not a growing set
		// of per-packet goroutines after successive borrower cancellations.
		for range 64 {
			call, cancel := context.WithCancelCause(t.Context())
			go func() { result <- sender.send(call, []byte("not submitted")) }()
			synctest.Wait()
			cancel(denied)
			if err := <-result; !errors.Is(err, denied) {
				t.Fatal("canceled queued sender did not join", err)
			}
		}
		if calls.Load() != 1 {
			t.Fatal("blocked session started another library enqueue", calls.Load())
		}
		select {
		case <-sender.done:
			t.Fatal("borrower cancellation retired shared session sender")
		default:
		}
		close(release)
		if got := <-observed; string(got) != "first" {
			t.Fatal("canceled caller mutated in-flight packet", string(got))
		}
		if err := sender.send(t.Context(), []byte("sibling")); err != nil {
			t.Fatal("sibling could not reuse session sender", err)
		}
		if got := <-observed; string(got) != "sibling" {
			t.Fatal("canceled queued packet reached transport", string(got))
		}
		stop()
		<-sender.done
		if err := sender.send(t.Context(), []byte("late")); !errors.Is(err, context.Canceled) {
			t.Fatal("stopped session accepted a late packet", err)
		}
	})
}

func TestQUICDatagramSenderSessionStopJoinsBlockedLibraryEnqueue(t *testing.T) {
	lifetime, stop := context.WithCancel(t.Context())
	defer stop()
	started := make(chan struct{})
	sender := newQUICDatagramSender(lifetime, func(context.Context, []byte) error {
		close(started)
		<-lifetime.Done() // closing QUIC releases its queue wait.
		return context.Cause(lifetime)
	})
	result := make(chan error, 1)
	go func() { result <- sender.send(t.Context(), []byte("packet")) }()
	<-started
	stop()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("session shutdown returned send success", err)
	}
	<-sender.done
}

func TestQUICDatagramSenderPreservesEnqueueFailure(t *testing.T) {
	lifetime, stop := context.WithCancel(t.Context())
	defer stop()
	failed := errors.New("fixture enqueue failure")
	sender := newQUICDatagramSender(lifetime, func(context.Context, []byte) error { return failed })
	if err := sender.send(t.Context(), []byte("packet")); !errors.Is(err, failed) {
		t.Fatal("enqueue cause was lost", err)
	}
	stop()
	<-sender.done
}

func TestQUICDatagramSenderThroughSessionOwnsAndJoinsWorker(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	client, server := newQUICPairWithConfig(t, config, config)
	packets, incoming := client.(DatagramSession), server.(DatagramSession)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	call, canceled := context.WithCancelCause(ctx)
	stopped := errors.New("borrower stopped")
	canceled(stopped)
	if err := packets.SendDatagram(call, []byte("canceled")); !errors.Is(err, stopped) {
		t.Fatal("session ignored canceled borrower", err)
	}
	if err := client.Err(); err != nil {
		t.Fatal("borrower cancellation closed session", err)
	}
	if err := packets.SendDatagram(ctx, []byte("current")); err != nil {
		t.Fatal(err)
	}
	if got, err := incoming.ReceiveDatagram(ctx); err != nil || string(got) != "current" {
		t.Fatal("session lost packet or sent canceled input", string(got), err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.(*quicSession).packets.done:
	default:
		t.Fatal("session close returned before packet worker joined")
	}
	// a session closed without packet traffic seals lazy worker startup too.
	_ = server.Close()
	if server.(*quicSession).packets != nil {
		t.Fatal("unused receiver started an outgoing packet worker")
	}
	if err := incoming.SendDatagram(ctx, []byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatal("late send revived closed session", err)
	}
	if server.(*quicSession).packets != nil {
		t.Fatal("late send started a worker after shutdown")
	}
}
