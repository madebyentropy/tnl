package service

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

type publicBootstrapFaultSession struct {
	muxsession.Session
	armed     atomic.Bool
	operation error
	cleanup   error
	closing   chan struct{}
	release   chan struct{}
	closes    atomic.Int32
}

func (s *publicBootstrapFaultSession) AcceptStream(ctx context.Context) (muxsession.Stream, error) {
	raw, err := s.Session.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &publicBootstrapFaultStream{Stream: raw, owner: s}, nil
}

type publicBootstrapFaultStream struct {
	muxsession.Stream
	owner *publicBootstrapFaultSession
	once  sync.Once
	err   error
}

func (s *publicBootstrapFaultStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if s.owner.armed.Load() {
		return 0, s.owner.operation
	}
	return n, err
}

func (s *publicBootstrapFaultStream) Close() error {
	s.once.Do(func() {
		s.owner.closes.Add(1)
		err := s.Stream.Close()
		close(s.owner.closing)
		<-s.owner.release
		s.err = errors.Join(err, s.owner.cleanup)
	})
	return s.err
}

func TestClaimedPublicBootstrapJoinsAndRetainsOperationAndClose(t *testing.T) {
	for _, cause := range []error{context.Canceled, net.ErrClosed} {
		t.Run(cause.Error(), func(t *testing.T) {
			f := newPublicCarrierFixture(t)
			operation := errors.New("public bootstrap read failed")
			cleanup := &muxsession.QUICTransportCloseError{Err: cause}
			var wire *publicBootstrapFaultSession
			claimed, relay := newClaimedTestPair(t, f.peer.bound, 0, func(session muxsession.Session) muxsession.Session {
				wire = &publicBootstrapFaultSession{Session: session, operation: operation, cleanup: cleanup,
					closing: make(chan struct{}), release: make(chan struct{})}
				return wire
			})
			unblock := sync.OnceFunc(func() { close(wire.release) })
			defer unblock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- claimed.Serve(ctx) }()
			raw, accepted, err := relay.OpenServiceForwardingDelivery(ctx, f.header)
			if err != nil || !accepted {
				t.Fatal("peer framing was not accepted", accepted, err)
			}
			defer raw.Close()
			wire.armed.Store(true)
			if _, err := raw.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			claimedAwait(t, wire.closing)
			cancel()
			select {
			case err := <-done:
				t.Fatal("claimed owner escaped bootstrap cleanup", err)
			default:
			}
			unblock()
			if err := claimedAwait(t, done); !errors.Is(err, operation) || !errors.Is(err, cleanup) {
				t.Fatal("claimed owner lost bootstrap or physical close failure", err)
			}
			if wire.closes.Load() != 1 {
				t.Fatal("bootstrap cleanup did not close once", wire.closes.Load())
			}
		})
	}
}

func TestPublicPeerPruningTransfersJoinedCleanupToDrainOnce(t *testing.T) {
	f, ctx := publicPeerResourceFixture(t)
	b := f.peer.bound
	cleanup := &muxsession.QUICTransportCloseError{Err: net.ErrClosed}
	retired := f.peer
	retired.until = time.Now().Add(-time.Second)
	retired.done = make(chan struct{})
	retired.cleanupErr = cleanup
	retired.cancel()
	close(retired.done)
	b.publicPeers[retired.id] = retired
	for range 2 {
		next := nextPublicPeerResource(t, f)
		result := claimedAwait(t, next.open(ctx, 1, func(exchange io.ReadWriter) error {
			return activatePublicCarrier(exchange, next.header.Peer.PeerID, 1)
		}))
		if result.err != nil {
			t.Fatal(result.err)
		}
		defer result.connection.Close()
	}
	b.mu.Lock()
	pruned := b.publicPeers[retired.id] == nil
	b.mu.Unlock()
	if !pruned {
		t.Fatal("expired joined peer retained replay evidence")
	}
	if err := b.startDrain(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	result := b.joinDrain()
	var count func(error) int
	count = func(err error) int {
		if err == cleanup {
			return 1
		}
		switch e := err.(type) {
		case interface{ Unwrap() []error }:
			n := 0
			for _, child := range e.Unwrap() {
				n += count(child)
			}
			return n
		case interface{ Unwrap() error }:
			return count(e.Unwrap())
		default:
			return 0
		}
	}
	if count(result) != 1 {
		t.Fatal("drain lost or duplicated pruned physical cleanup", result)
	}
}
