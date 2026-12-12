package service

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
)

type blockedPeerWriter struct {
	net.Conn
	entered chan struct{}
	once    sync.Once
}

func TestPublicPeerForcedRetirementDoesNotWaitForRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, header := newPublicPeerCleanupOwner(t)
		data, otherData := net.Pipe()
		defer otherData.Close()
		finish, otherFinish := net.Pipe()
		defer otherFinish.Close()
		delivery, err := p.visitorDelivery(t.Context(), header.VisitorConnectionID, &publicPeerVisitor{
			data:   &blockedPeerWriter{Conn: data, entered: make(chan struct{})},
			finish: &blockedPeerWriter{Conn: finish, entered: make(chan struct{})},
		})
		if err != nil {
			t.Fatal(err)
		}
		visitor, code := p.bound.reserveHTTP(t.Context(), tunnel.ServiceForwardingRef(header), delivery.connection, header, delivery.interrupt)
		if visitor == nil || code != "" {
			t.Fatal("visitor could not reserve before forced retirement", code)
		}
		started := time.Now()
		if err := visitor.http.retire(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(started); elapsed != 0 {
			t.Fatal("forced retirement spent the graceful recovery interval", elapsed)
		}
		if t.Context().Err() != nil || p.ctx.Err() != nil {
			t.Fatal("forced visitor retirement canceled its peer")
		}
	})
}

func (s *blockedPeerWriter) Write(b []byte) (int, error) {
	s.once.Do(func() { close(s.entered) })
	return s.Conn.Write(b)
}
func (s *blockedPeerWriter) CloseWrite() error  { return nil }
func (s *blockedPeerWriter) Reset(uint32) error { return s.Conn.Close() }

func TestPublicPeerFullCloseInterruptsBlockedResponseWriter(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	data, otherData := net.Pipe()
	defer otherData.Close()
	finish, otherFinish := net.Pipe()
	defer otherFinish.Close()
	entered := make(chan struct{})
	p, _ := newPublicPeerCleanupOwner(t)
	// this fixture has no packet loss or recovery interval; keep the one-second
	// physical close bound while checking the production delivery composition.
	_ = p.packets.Close()
	var err error
	p.packets, err = peer.New(ctx, peer.Config{Key: [32]byte{2}, Role: 1,
		Paths:         [2]peer.Carrier{peer.NewCarrierSlot(), peer.NewCarrierSlot()},
		ProbeInterval: time.Millisecond, PathTimeout: 3 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := p.visitorDelivery(ctx, "visitor", &publicPeerVisitor{
		data:   &blockedPeerWriter{Conn: data, entered: entered},
		finish: &blockedPeerWriter{Conn: finish, entered: make(chan struct{})},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapper := &replayConn{Conn: delivery.connection, reader: delivery.connection}
	if delivery.closeWrite != nil {
		wrapper.endStream = func() error { return delivery.closeWrite(ctx) }
	}
	written := make(chan error, 1)
	go func() { _, err := wrapper.Write([]byte("blocked response")); written <- err }()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- wrapper.Close() }()
	select {
	case err := <-closed:
		if err == nil {
			t.Error("blocked response unexpectedly completed delivery")
		}
	case <-time.After(2 * time.Second):
		t.Error("full close waited for parent cancellation behind the writer")
		cancel()
		<-closed
	}
	if ctx.Err() != nil {
		t.Error("visitor full close required peer cancellation", ctx.Err())
	}
	if err := <-written; err == nil {
		t.Error("full close did not interrupt the blocked response writer")
	}
}
