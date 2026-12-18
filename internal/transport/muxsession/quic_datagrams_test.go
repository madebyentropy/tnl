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
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

func TestRelayUDPPartialBatchNeverReplaysSubmittedPrefix(t *testing.T) {
	for _, stop := range []string{"suffix", "error", "canceled", "congested", "joined", "unsupported", "fallback-canceled", "fallback-error", "ordinary-error", "stalled", "revoked", "fallback-revoked"} {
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
					case "unsupported", "fallback-canceled", "fallback-error", "fallback-revoked":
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
				case "unsupported", "fallback-revoked":
				default:
					t.Fatal("blocking fallback on a supported socket")
				}
				return len(b), nil
			}
			sender.socket = socket
			check := func(first, end int) bool {
				if first != len(seen) || end <= first || end > 4 {
					t.Fatal("checked the wrong physical suffix", first, end, seen)
				}
				return !(stop == "revoked" && first == 2 || stop == "fallback-revoked" && first == 3)
			}
			sent, err := left.(DatagramSession).SendDatagrams(ctx, [][]byte{{1}, {2}, {3}, {4}}, check)
			want, cause := 4, error(nil)
			switch stop {
			case "error", "joined":
				want, cause = 2, failed
			case "canceled":
				want, cause = 2, context.Canceled
			case "revoked":
				want, cause = 2, ErrDatagramRefused
			case "fallback-revoked":
				want, cause = 3, ErrDatagramRefused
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
	wire, err := client.writer.Seal(make([]byte, tunnelv1.MaxRelayUDPBytes), []byte("current"))
	if err != nil {
		t.Fatal(err)
	}
	source := server.conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	wrong := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), source.Port())
	if !server.socket.Dispatch(wire, wrong) || server.in.Depth() != 0 {
		t.Fatal("record escaped source fence")
	}
	moved := netip.AddrPortFrom(source.Addr(), source.Port()^1)
	if !server.socket.Dispatch(wire, moved) || server.in.Depth() != 1 {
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

func TestRelayUDPReadyPrefixChecksEverySourceAndRecord(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, right := newQUICPairWithConfig(t, config, config)
	client, server := left.(*quicSession).relay, right.(*quicSession).relay
	source := server.conn.RemoteAddr().(*net.UDPAddr)
	var messages [6]ipv4.Message
	for i := range messages {
		wire, err := client.writer.Seal(make([]byte, tunnelv1.MaxRelayUDPBytes), []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		messages[i] = ipv4.Message{Buffers: [][]byte{wire}, N: len(wire), Addr: source}
	}
	messages[1].Addr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: source.Port}
	messages[2] = messages[0]
	messages[3].Buffers[0][messages[3].N-1] ^= 1
	messages[5].Buffers[0][0] = 0xc0
	if n := server.socket.DispatchReady(messages[:]); n != 5 || server.in.Depth() != 2 {
		t.Fatal("consumed QUIC or accepted a changed source, replay or bad tag", n, server.in.Depth())
	}
	for _, i := range []int{1, 3} {
		m := &messages[i]
		if i == 3 {
			m.Buffers[0][m.N-1] ^= 1
		}
		server.socket.Dispatch(m.Buffers[0], source.AddrPort())
	}
	for _, m := range messages {
		clear(m.Buffers[0])
	}
	var records [4]OwnedDatagram
	n, err := right.(*quicSession).ReceiveDatagrams(t.Context(), records[:])
	if err != nil || n != len(records) {
		t.Fatal("rejected records consumed replay positions", n, err)
	}
	for i, want := range []byte{0, 4, 1, 3} {
		if !bytes.Equal(records[i].Data, []byte{want}) {
			t.Fatal("socket reuse or batch compaction changed the record", i)
		}
		records[i].Buffer.Release()
	}
}

func TestRelayUDPOverflowConsumesAuthenticatedRecord(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, right := newQUICPairWithConfig(t, config, config)
	client, server := left.(*quicSession).relay, right.(*quicSession).relay
	source := server.conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	next := func() []byte {
		t.Helper()
		wire, err := client.writer.Seal(make([]byte, tunnelv1.MaxRelayUDPBytes), []byte("current"))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	const capacity = 16 * DatagramBurst
	for range capacity {
		server.socket.Dispatch(next(), source)
	}
	wire := next()
	wire[len(wire)-1] ^= 1
	server.socket.Dispatch(wire, source)
	if server.in.Depth() != capacity || server.socket.QueueDrops() != 0 {
		t.Fatal("invalid record charged to the full queue")
	}
	wire[len(wire)-1] ^= 1
	server.socket.Dispatch(wire, source)
	var one [1]OwnedDatagram
	if n, err := right.(*quicSession).ReceiveDatagrams(t.Context(), one[:]); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	one[0].Buffer.Release()
	server.socket.Dispatch(wire, source)
	if server.in.Depth() != capacity-1 || server.socket.QueueDrops() != 1 {
		t.Fatal("overflowed record reentered the queue or lost its drop count")
	}
	server.socket.Dispatch(next(), source)
	if server.in.Depth() != capacity {
		t.Fatal("overflow blocked a fresh record")
	}
}

func receiveDatagram(ctx context.Context, s DatagramSession) ([]byte, error) {
	var one [1]OwnedDatagram
	n, err := s.ReceiveDatagrams(ctx, one[:])
	if n == 0 {
		return nil, err
	}
	defer one[0].Buffer.Release()
	return bytes.Clone(one[0].Data), err
}

func TestQUICDatagramSenderCancellationKeepsOneSessionWriter(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, right := newQUICPairWithConfig(t, config, config)
	sender, reader := left.(*quicSession), right.(*quicSession).relay.reader
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	observed := make(chan string, 2)
	sender.relay.socket = &RelaySocket{write: func(wire []byte, _ net.Addr) (int, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		data, err := reader.Open(wire)
		observed <- string(data)
		return len(wire), err
	}}
	call, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	denied := errors.New("packet owner stopped")
	result := make(chan error, 1)
	go func() {
		n, err := sender.SendDatagrams(call, [][]byte{[]byte("first"), []byte("suffix")}, nil)
		if n != 1 {
			t.Error("cancellation changed the physical prefix", n)
		}
		result <- err
	}()
	<-started
	cancel(denied)
	for range 64 {
		wait, stop := context.WithCancelCause(t.Context())
		queued := make(chan error, 1)
		go func() {
			_, err := sender.SendDatagrams(wait, [][]byte{[]byte("not submitted")}, nil)
			queued <- err
		}()
		stop(denied)
		if err := <-queued; !errors.Is(err, denied) {
			t.Error("canceled queued sender did not join", err)
		}
	}
	if calls.Load() != 1 || len(result) != 0 {
		t.Error("cancellation released borrowed storage or started another write")
	}
	close(release)
	if err := <-result; !errors.Is(err, denied) || <-observed != "first" {
		t.Fatal("lost the cancellation or the accepted prefix", err)
	}
	n, err := sender.SendDatagrams(t.Context(), [][]byte{[]byte("sibling")}, nil)
	if err != nil || n != 1 || <-observed != "sibling" || calls.Load() != 2 {
		t.Fatal("sibling could not reuse the writer", err)
	}
}

func TestQUICDatagramSenderSessionStopJoinsPhysicalFailure(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	left, _ := newQUICPairWithConfig(t, config, config)
	sender := left.(*quicSession)
	started, release := make(chan struct{}), make(chan struct{})
	failed := errors.New("socket failure")
	sender.relay.socket = &RelaySocket{write: func([]byte, net.Addr) (int, error) {
		close(started)
		<-release
		return 0, failed
	}}
	result, closed := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := sender.SendDatagrams(t.Context(), [][]byte{[]byte("packet")}, nil)
		result <- err
	}()
	<-started
	go func() { closed <- sender.Close() }()
	<-sender.relay.released
	if len(closed) != 0 {
		t.Error("session returned before the physical write joined")
	}
	close(release)
	if err := <-result; !errors.Is(err, failed) {
		t.Fatal("session shutdown lost the socket failure", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}

func TestQUICDatagramSenderThroughSessionFencesLateWrites(t *testing.T) {
	config := &quic.Config{EnableDatagrams: true}
	client, server := newQUICPairWithConfig(t, config, config)
	packets, incoming := client.(DatagramSession), server.(DatagramSession)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	call, canceled := context.WithCancelCause(ctx)
	stopped := errors.New("borrower stopped")
	canceled(stopped)
	if n, err := packets.SendDatagrams(call, [][]byte{[]byte("canceled")}, nil); n != 0 || !errors.Is(err, stopped) {
		t.Fatal("session ignored canceled borrower", err)
	}
	if err := client.Err(); err != nil {
		t.Fatal("borrower cancellation closed session", err)
	}
	if n, err := packets.SendDatagrams(ctx, [][]byte{[]byte("current")}, nil); n != 1 || err != nil {
		t.Fatal(err)
	}
	if got, err := receiveDatagram(ctx, incoming); err != nil || string(got) != "current" {
		t.Fatal("session lost packet or sent canceled input", string(got), err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
	if n, err := incoming.SendDatagrams(ctx, [][]byte{[]byte("late")}, nil); n != 0 || !errors.Is(err, ErrClosed) {
		t.Fatal("late send revived closed session", err)
	}
	if server.(*quicSession).relay.burst != nil {
		t.Fatal("late send started a writer after shutdown")
	}
}
