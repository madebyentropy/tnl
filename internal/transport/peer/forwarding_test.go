//go:build !js || !wasm

package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	quic "github.com/quic-go/quic-go"
)

func forwardingTestPair(t *testing.T, ctx context.Context, sockets [2]*Socket, modes [2]pathselection.Mode) [2]*ForwardingConn {
	t.Helper()
	serverTLS, clientTLS := peerTLS(t)
	left, right := tcpPair(t)
	connections := [2]*ForwardingConn{
		NewForwardingConn(ctx, left, ForwardingOptions{TLS: clientTLS, Socket: sockets[0], Direct: sockets[0] != nil, PathSelection: modes[0], Connectivity: ConnectivityOptions{IncludeLoopback: true}}),
		NewForwardingConn(ctx, right, ForwardingOptions{TLS: serverTLS, Socket: sockets[1], Server: true, Direct: sockets[1] != nil, PathSelection: modes[1], Connectivity: ConnectivityOptions{IncludeLoopback: true}}),
	}
	t.Cleanup(func() {
		var joined sync.WaitGroup
		for _, connection := range connections {
			joined.Go(func() { _ = connection.Close() })
		}
		joined.Wait()
	})
	setup, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	results := make(chan error, 2)
	for _, connection := range connections {
		go func() { results <- connection.Handshake(setup) }()
	}
	for range connections {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	return connections
}

func forwardingTestSockets(t *testing.T, ctx context.Context) (sockets [2]*Socket, gates [2]*connectivityGate) {
	t.Helper()
	for side := range sockets {
		packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gates[side] = &connectivityGate{PacketConn: packet}
		sockets[side], err = ListenSocketPacket(ctx, gates[side])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sockets[side].Close() })
	}
	return sockets, gates
}

func TestForwardingPeerRetainsStreamAcrossDirectFallback(t *testing.T) {
	for _, mode := range []pathselection.Mode{pathselection.Auto, pathselection.PreferDirect} {
		t.Run(string(mode), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			sockets, gates := forwardingTestSockets(t, ctx)
			connections := forwardingTestPair(t, ctx, sockets, [2]pathselection.Mode{mode, mode})
			check := func(message string) {
				t.Helper()
				sent := make(chan error, 1)
				go func() { _, err := io.WriteString(connections[0], message); sent <- err }()
				got := make([]byte, len(message))
				if _, err := io.ReadFull(connections[1], got); err != nil || string(got) != message {
					t.Fatalf("retained stream: %q %v", got, err)
				}
				if err := <-sent; err != nil {
					t.Fatal(err)
				}
			}
			check("before direct")
			// cold direct delivery collects evidence before quality comparisons.
			awaitPath(t, ctx, connections[0].packets, connections[1].packets, Direct)
			check("on direct")
			for _, gate := range gates {
				gate.dropDirect.Store(true)
			}
			awaitPath(t, ctx, connections[0].packets, connections[1].packets, RelayA)
			check("same stream after direct loss")
			if err := connections[0].CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var extra [1]byte
			if n, err := connections[1].Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("half-close: %d %v", n, err)
			}
			if _, err := connections[1].Write([]byte("reply")); err != nil {
				t.Fatal(err)
			}
			var reply [5]byte
			if _, err := io.ReadFull(connections[0], reply[:]); err != nil || string(reply[:]) != "reply" {
				t.Fatalf("reverse after half-close: %q %v", reply, err)
			}
		})
	}
}

func TestForwardingPeerSelectsQualityIndependentlyWithoutClosingStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sockets, gates := forwardingTestSockets(t, ctx)
	connections := forwardingTestPair(t, ctx, sockets, [2]pathselection.Mode{pathselection.Auto, pathselection.PreferDirect})
	awaitPath(t, ctx, connections[0].packets, connections[1].packets, Direct)
	for _, gate := range gates {
		gate.directDelay.Store(int64(80 * time.Millisecond))
	}
	awaitDirectCondition(t, ctx, func() bool {
		return connections[0].packets.ActivePath() == RelayA && connections[0].packets.PathHealthy(Direct)
	})
	if connections[1].packets.ActivePath() != Direct || !connections[1].packets.PathHealthy(Direct) {
		t.Fatal("ingress policy retuned the publisher or removed healthy direct UDP")
	}
	for side := range connections {
		if _, err := connections[side].Write([]byte("same stream")); err != nil {
			t.Fatal(err)
		}
		var got [11]byte
		if _, err := io.ReadFull(connections[1-side], got[:]); err != nil || string(got[:]) != "same stream" {
			t.Fatal("quality switch changed the stream", err)
		}
	}
}

func TestForwardingPeerCloseDeliversFinalBytesAndJoins(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	sockets, _ := forwardingTestSockets(t, ctx)
	connections := forwardingTestPair(t, ctx, sockets, [2]pathselection.Mode{})
	awaitPath(t, ctx, connections[0].packets, connections[1].packets, Direct)
	results := make(chan error, 1)
	payload := bytes.Repeat([]byte("final application bytes\n"), 10000)
	go func() {
		_, err := connections[1].Write(payload)
		results <- errors.Join(err, connections[1].Close())
	}()
	got, err := io.ReadAll(connections[0])
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("close dropped final application bytes", len(got), err)
	}
	if err := connections[0].Close(); err != nil {
		t.Fatal("close ingress", err)
	}
	if err := <-results; err != nil {
		t.Fatal("close publisher", err)
	}
	if _, err := connections[0].Write([]byte("after close")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("closed connection accepted a write", err)
	}
}

func TestForwardingPeerRejectsUntrustedPublisher(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverTLS, _ := peerTLS(t)
	left, right := tcpPair(t)
	client := NewForwardingConn(ctx, left, ForwardingOptions{TLS: &tls.Config{ServerName: "peer.test"}})
	server := NewForwardingConn(ctx, right, ForwardingOptions{TLS: serverTLS, Server: true})
	defer client.Close()
	defer server.Close()
	result := make(chan error, 1)
	go func() { result <- server.Handshake(ctx) }()
	if err := client.Handshake(ctx); err == nil {
		t.Fatal("untrusted publisher was accepted")
	}
	_ = client.outer.Close()
	if err := <-result; err == nil {
		t.Fatal("server accepted failed publisher authentication")
	}
}

func TestForwardingPeerCloseJoinsBlockedBootstrap(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, trust := peerTLS(t)
	left, right := net.Pipe()
	defer right.Close()
	connection := NewForwardingConn(ctx, left, ForwardingOptions{TLS: trust})
	result := make(chan error, 1)
	go func() { result <- connection.Handshake(ctx) }()
	_ = connection.Close()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("closed bootstrap succeeded")
		}
	case <-ctx.Done():
		t.Fatal("close did not join bootstrap")
	}
}

func TestForwardingPeerRelayEndRetainsIndependentCleanupFailure(t *testing.T) {
	independent := errors.New("independent relay cleanup failed")
	for _, test := range []struct {
		name string
		end  error
		want error
	}{
		{"closed", quic.ErrStreamClosed, nil},
		{"closed twice", errors.Join(quic.ErrStreamClosed, quic.ErrStreamClosed), nil},
		{"yamux closed", yamux.ErrStreamClosed, nil},
		{"yamux joined", errors.Join(yamux.ErrStreamClosed, independent), independent},
		{"independent", independent, independent},
		{"joined", errors.Join(quic.ErrStreamClosed, independent), independent},
		{"canceled", context.Canceled, context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			ends := 0
			connection := NewForwardingConn(t.Context(), left, ForwardingOptions{
				EndRelay: func(context.Context) error { ends++; return test.end },
			})
			for range 2 {
				err := connection.Close()
				if test.want == nil && err != nil || test.want != nil && !errors.Is(err, test.want) {
					t.Fatal("relay cleanup changed its failure", err)
				}
			}
			if ends != 1 {
				t.Fatal("relay end ran more than once", ends)
			}
		})
	}
}

func TestForwardingPeerFullCloseDoesNotWaitForVisitorTCPFIN(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	connections := forwardingTestPair(t, ctx, [2]*Socket{}, [2]pathselection.Mode{})
	result := make(chan error, 1)
	go func() {
		_, err := io.WriteString(connections[1], "complete response")
		result <- errors.Join(err, connections[1].Close())
	}()
	got, err := io.ReadAll(connections[0])
	if err != nil || string(got) != "complete response" {
		t.Fatal("publisher full close dropped its response", string(got), err)
	}
	// the visitor has consumed its response but has not closed its TCP write
	// direction. publisher retirement must not depend on that later close.
	if err := <-result; err != nil {
		t.Fatal("publisher waited for visitor TCP FIN", err)
	}
	if err := connections[0].Close(); err != nil {
		t.Fatal("close ingress after publisher retirement", err)
	}
}

func TestForwardingPeerPublisherHalfCloseKeepsVisitorWritesLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	connections := forwardingTestPair(t, ctx, [2]*Socket{}, [2]pathselection.Mode{})
	if _, err := io.WriteString(connections[1], "response"); err != nil {
		t.Fatal(err)
	}
	if err := connections[1].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(connections[0]); err != nil || string(got) != "response" {
		t.Fatal("publisher half-close dropped its response", string(got), err)
	}
	if _, err := io.WriteString(connections[0], "after half-close"); err != nil {
		t.Fatal("publisher half-close stopped visitor writes", err)
	}
	if err := connections[0].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(connections[1]); err != nil || string(got) != "after half-close" {
		t.Fatal("publisher half-close dropped visitor bytes", string(got), err)
	}
}

func TestForwardingPeerRelayCloseDrainsWithoutAnotherPacketRead(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	ended := make(chan struct{})
	connection := NewForwardingConn(t.Context(), left, ForwardingOptions{
		EndRelay: func(context.Context) error { close(ended); return nil },
	})
	connection.relay = &forwardingRelayConn{Conn: left, close: connection.closeRelay}
	connection.relayGraceful = true
	result := make(chan error, 1)
	go func() {
		<-ended
		_, err := io.WriteString(right, "queued carrier control bytes")
		result <- errors.Join(err, right.Close())
	}()
	if err := connection.Close(); err != nil {
		t.Fatal("relay cleanup failed", err)
	}
	if err := <-result; err != nil {
		t.Fatal("close waited for a future packet read instead of draining", err)
	}
}

func TestForwardingPeerCloseJoinsBlockedReaderWithLiveParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	connections := forwardingTestPair(t, ctx, [2]*Socket{}, [2]pathselection.Mode{})
	first := connections[0]
	reader := &deliveryReadObserver{Stream: first.stream, entered: make(chan struct{}), returned: make(chan struct{})}
	first.stream = reader
	readDone := make(chan error, 1)
	go func() { var b [1]byte; _, err := first.Read(b[:]); readDone <- err }()
	<-reader.entered
	closed := make(chan error, 1)
	go func() { closed <- first.Close() }()
	select {
	case err := <-closed:
		if err == nil {
			t.Error("idle publisher completed delivery without its final bytes")
		}
	case <-time.After(3 * time.Second):
		t.Error("close waited for parent cancellation behind the reader")
		cancel()
		<-closed
	}
	if ctx.Err() != nil {
		t.Fatal("close required parent cancellation", ctx.Err())
	}
	select {
	case <-reader.returned:
	default:
		t.Error("close did not join the blocked stream read")
	}
	select {
	case <-first.finishDone:
	default:
		t.Error("close did not join the acknowledgment worker")
	}
	if err := <-readDone; err == nil || errors.Is(err, io.EOF) {
		t.Fatal("idle reader was not interrupted", err)
	}
}

func TestForwardingPeerCloseJoinsDeadlineInterruptionAndAcknowledgment(t *testing.T) {
	testDeliveryCloseJoinsInterruption(t, func(ctx context.Context, data, finish muxsession.Stream) (io.Closer, error) {
		connection := NewForwardingConn(ctx, data, ForwardingOptions{})
		connection.stream, connection.finish = data, finish
		connection.workers.Go(func() {
			defer close(connection.finishDone)
			connection.finishErr = connection.acknowledgeDelivery()
		})
		return connection, nil
	})
}
