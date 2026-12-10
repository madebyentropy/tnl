package peer

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func deliveryTestStreams(t *testing.T, ctx context.Context, p *sessionTestPair) [2]muxsession.Stream {
	t.Helper()
	var streams [2]muxsession.Stream
	var err error
	streams[0], err = p.sessions[0].OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = streams[0].Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	streams[1], err = p.sessions[1].AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var intro [1]byte
	if _, err = io.ReadFull(streams[1], intro[:]); err != nil {
		t.Fatal(err)
	}
	return streams
}

func deliveryTestConns(t *testing.T, ctx context.Context, p *sessionTestPair) [2]*DeliveryConn {
	t.Helper()
	data, finish := deliveryTestStreams(t, ctx, p), deliveryTestStreams(t, ctx, p)
	var connections [2]*DeliveryConn
	for side := range connections {
		var err error
		connections[side], err = NewDeliveryConn(ctx, data[side], finish[side], side == 1)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, c := range connections {
			_ = c.Close()
		}
	})
	return connections
}

func TestPeerDeliveryHalfCloseFinalBytesAndSiblingIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 8)
	first := deliveryTestConns(t, ctx, p)
	sibling := deliveryTestConns(t, ctx, p)
	if err := first[0].CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(first[1]); err != nil || len(got) != 0 {
		t.Fatal("lost ingress half-close", len(got), err)
	}
	final := bytes.Repeat([]byte("final bytes\n"), 32768)
	published := make(chan error, 1)
	go func() {
		_, err := first[1].Write(final)
		if err == nil {
			err = first[1].Close()
		}
		published <- err
	}()
	got, err := io.ReadAll(first[0])
	if err != nil || !bytes.Equal(got, final) {
		t.Fatal("full close lost final bytes", len(got), err)
	}
	select {
	case err := <-published:
		if err != nil {
			t.Fatal("publisher completion failed", err)
		}
	case <-ctx.Done():
		t.Fatal("publisher did not receive consumption acknowledgment")
	}
	if err := first[0].Close(); err != nil {
		t.Fatal(err)
	}
	for side := range 2 {
		if _, err := io.WriteString(sibling[side], "sibling"); err != nil {
			t.Fatal(err)
		}
		var got [7]byte
		if _, err := io.ReadFull(sibling[1-side], got[:]); err != nil || string(got[:]) != "sibling" {
			t.Fatal("closing visitor damaged sibling", err)
		}
	}
	select {
	case <-p.sessions[0].Done():
		t.Fatal("visitor close retired shared peer")
	default:
	}
}

func TestPeerDeliveryCancellationUnblocksOnlyItsVisitor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := newSessionTestPair(t, ctx, 8)
	life, stop := context.WithCancel(ctx)
	first := deliveryTestConns(t, life, p)
	sibling := deliveryTestConns(t, ctx, p)
	result := make(chan error, 1)
	go func() { var b [1]byte; _, err := first[0].Read(b[:]); result <- err }()
	stop()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancellation did not interrupt read")
		}
	case <-ctx.Done():
		t.Fatal("cancelled visitor reader stayed blocked")
	}
	_ = first[0].Close()
	_ = first[1].Close()
	if _, err := io.WriteString(sibling[0], "ok"); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(sibling[1], b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatal("cancelled sibling damaged peer", err)
	}
}
