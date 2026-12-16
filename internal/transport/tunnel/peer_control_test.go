package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func peerCapacityRequest(id int) tunnelv1.PeerControlMessage {
	return tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlCapacity, VisitorConnectionID: fmt.Sprintf("vc_%022d", id)}
}

func TestPeerControlReplyDeadlineAtFrameBoundary(t *testing.T) {
	for _, prefix := range []int{0, 1, 4} {
		t.Run(fmt.Sprintf("bytes=%d", prefix), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := tunnelContext(t)
				left, right := newMemoryPair(t)
				local, err := left.OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				remote, err := right.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				// leave the reply unread until its own deadline. a complete length
				// prefix still makes a zero-byte payload write a partial frame.
				control, err := NewPeerControl(ctx, remote, 2, func(context.Context, tunnelv1.PeerControlMessage) error { return nil })
				if err != nil {
					t.Fatal(err)
				}
				defer control.Close()
				deadline := time.Now().Add(time.Second)
				control.queueReply(tunnelv1.PeerControlMessage{Number: 1, Kind: tunnelv1.PeerControlRenew, Reply: true, Deadline: deadline})
				if _, err := io.ReadFull(local, make([]byte, prefix)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				time.Sleep(time.Until(deadline))
				synctest.Wait()
				if prefix > 0 {
					if !errors.Is(control.Err(), os.ErrDeadlineExceeded) {
						t.Fatal("partial reply left shared framing reusable", control.Err())
					}
					return
				}
				if control.Err() != nil {
					t.Fatal("expired unsent reply stopped the peer", control.Err())
				}
				request := peerCapacityRequest(2)
				request.Number, request.Deadline = 2, deadline.Add(time.Second)
				if err := tunnelv1.WritePeerControl(local, request); err != nil {
					t.Fatal(err)
				}
				reply, err := tunnelv1.ReadPeerControl(local)
				if err != nil || !reply.Reply || reply.Number != 2 || reply.Kind != request.Kind || reply.Code != "" {
					t.Fatal("sibling lost its reply or received a replay", reply, err)
				}
			})
		})
	}
}

func TestPeerControlConcurrentDirections(t *testing.T) {
	ctx := tunnelContext(t)
	left, right := newMemoryPair(t)
	local, err := left.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := right.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var called atomic.Int32
	handler := func(ctx context.Context, m tunnelv1.PeerControlMessage) error {
		called.Add(1)
		return context.Cause(ctx)
	}
	var controls [2]*PeerControl
	controls[0], err = NewPeerControl(ctx, local, 128, handler)
	if err != nil {
		t.Fatal(err)
	}
	controls[1], err = NewPeerControl(ctx, remote, 128, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, c := range controls {
			_ = c.Close()
		}
	})
	var workers sync.WaitGroup
	results := make(chan error, 192)
	for side := range 2 {
		for id := range 96 {
			workers.Go(func() { results <- controls[side].Request(ctx, peerCapacityRequest(id)) })
		}
	}
	workers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if called.Load() != 192 {
		t.Fatal("lost exchanges", called.Load())
	}
}

func TestPeerControlAbandonedRequestDoesNotBlockSiblingOrLateReply(t *testing.T) {
	ctx := tunnelContext(t)
	left, right := newMemoryPair(t)
	local, err := left.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := right.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	handler := func(ctx context.Context, m tunnelv1.PeerControlMessage) error {
		if m.VisitorConnectionID == peerCapacityRequest(0).VisitorConnectionID {
			close(entered)
			defer close(returned)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return context.Cause(ctx)
	}
	client, err := NewPeerControl(ctx, local, 2, handler)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewPeerControl(ctx, remote, 2, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	call, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() { result <- client.Request(call, peerCapacityRequest(0)) }()
	await(t, entered)
	cancel()
	if err := await(t, result); !errors.Is(err, context.Canceled) {
		t.Fatal("request did not cancel", err)
	}
	if err := client.Request(ctx, peerCapacityRequest(1)); err != nil {
		t.Fatal("abandoned handler blocked sibling", err)
	}
	close(release)
	await(t, returned)
	if err := server.Request(ctx, peerCapacityRequest(2)); err != nil {
		t.Fatal("late reply broke duplex control", err)
	}
	if err := client.Request(ctx, peerCapacityRequest(3)); err != nil {
		t.Fatal("late reply broke subsequent exchange", err)
	}
}

func TestPeerControlCapacityDoesNotStopLiveExchange(t *testing.T) {
	ctx := tunnelContext(t)
	left, right := newMemoryPair(t)
	local, err := left.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := right.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	client, err := NewPeerControl(ctx, local, 2, func(context.Context, tunnelv1.PeerControlMessage) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewPeerControl(ctx, remote, 1, func(ctx context.Context, m tunnelv1.PeerControlMessage) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	result := make(chan error, 1)
	go func() { result <- client.Request(ctx, peerCapacityRequest(0)) }()
	await(t, entered)
	err = client.Request(ctx, peerCapacityRequest(1))
	var code *ProtocolError
	if !errors.As(err, &code) || code.Code != tunnelv1.CapacityExceeded {
		t.Fatal("incoming capacity was not bounded", err)
	}
	close(release)
	if err := await(t, result); err != nil {
		t.Fatal("exhaustion stopped existing exchange", err)
	}
}

func TestPeerControlRejectsCompletedRequestReplay(t *testing.T) {
	ctx := tunnelContext(t)
	left, right := newMemoryPair(t)
	local, err := left.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := right.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	control, err := NewPeerControl(ctx, remote, 2, func(context.Context, tunnelv1.PeerControlMessage) error { calls.Add(1); return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = control.Close() })
	request := peerCapacityRequest(0)
	request.Number, request.Deadline = 1, time.Now().Add(time.Second)
	if err := tunnelv1.WritePeerControl(local, request); err != nil {
		t.Fatal(err)
	}
	if _, err := tunnelv1.ReadPeerControl(local); err != nil {
		t.Fatal(err)
	}
	if err := tunnelv1.WritePeerControl(local, request); err != nil {
		t.Fatal(err)
	}
	await(t, control.Done())
	if calls.Load() != 1 {
		t.Fatal("replayed completed request", calls.Load())
	}
	if control.Err() == nil {
		t.Fatal("accepted replay")
	}
}
