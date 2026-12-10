package tunnel

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func TestConnectorPermissionSuspensionRepeatedRequestsCannotExtendOrRevive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := &ControlDelivery{}
		if err := gate.Suspend(time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		first := gate.until
		if time.Until(first) > controlDeliverySuspensionLimit {
			t.Fatal("suspension exceeded the real inner QUIC idle limit")
		}
		if err := gate.Suspend(time.Now().Add(time.Hour)); err != nil || !gate.until.Equal(first) {
			t.Fatal("repeated suspension extended the original bound", err)
		}
		if err := gate.Suspend(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if shared, err := gate.wait(tunnelContext(t)); !shared || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("suspension did not end at its fixed deadline", err)
		}
		if err := gate.Resume(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("late activation revived an expired suspension", err)
		}
		if err := gate.Suspend(time.Now().Add(time.Hour)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("a new pause revived expired control delivery", err)
		}
	})
}

type controlDeliveryTestStream struct {
	muxsession.Stream
	write func([]byte) (int, error)
}

func (s controlDeliveryTestStream) Write(b []byte) (int, error) { return s.write(b) }

type controlDeliveryResult struct {
	shared bool
	err    error
}

func TestControlDeliveryRequestCancellationCannotInterruptSiblingFraming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := newMemoryPair(t)
		stream, err := client.OpenStream(tunnelContext(t))
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		entered, release := make(chan struct{}), make(chan struct{})
		var writes atomic.Int32
		tracked := controlDeliveryTestStream{Stream: stream, write: func(b []byte) (int, error) {
			if writes.Add(1) == 1 {
				close(entered)
				<-release
			}
			return len(b), nil
		}}
		var delivery ControlDelivery
		gate := make(chan struct{}, 1)
		submit := func(ctx context.Context) <-chan controlDeliveryResult {
			done := make(chan controlDeliveryResult, 1)
			go func() {
				shared, err := delivery.write(ctx, tracked, gate, func(out io.Writer) error {
					_, err := io.WriteString(out, "bounded frame")
					return err
				})
				done <- controlDeliveryResult{shared, err}
			}()
			return done
		}
		first, stopFirst := context.WithCancel(tunnelContext(t))
		firstDone := submit(first)
		<-entered
		stopFirst()
		sibling := submit(tunnelContext(t))
		queued, stopQueued := context.WithCancel(tunnelContext(t))
		queuedDone := submit(queued)
		synctest.Wait()
		stopQueued()
		if result := <-queuedDone; result.shared || result.err != context.Canceled {
			t.Fatal("queued request cancellation damaged shared delivery", result)
		}
		select {
		case result := <-firstDone:
			t.Fatal("visitor cancellation interrupted an entered shared frame", result)
		default:
		}
		if writes.Load() != 1 {
			t.Fatal("a sibling entered the shared frame writer")
		}
		close(release)
		for _, done := range []<-chan controlDeliveryResult{firstDone, sibling} {
			if result := <-done; result.shared || result.err != nil {
				t.Fatal("cancellation reset framing or fabricated a failed write", result)
			}
		}
		if writes.Load() != 2 {
			t.Fatal("queued cancellation wrote or replayed a frame", writes.Load())
		}
	})
}

func TestControlDeliveryLatchesPartialFrameFailureBeforeSiblingWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := newMemoryPair(t)
		stream, err := client.OpenStream(tunnelContext(t))
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		var writes, failures atomic.Int32
		tracked := controlDeliveryTestStream{Stream: stream, write: func([]byte) (int, error) {
			writes.Add(1)
			return 1, io.ErrUnexpectedEOF
		}}
		delivery := ControlDelivery{failed: func(error) { failures.Add(1) }}
		gate := make(chan struct{}, 1)
		for range 2 {
			shared, err := delivery.write(tunnelContext(t), tracked, gate, func(out io.Writer) error {
				_, err := io.WriteString(out, "partial frame")
				return err
			})
			if !shared || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal("partial frame failure was lost", shared, err)
			}
		}
		if writes.Load() != 1 || failures.Load() != 1 {
			t.Fatal("a sibling reused failed framing or repeated owner cleanup", writes.Load(), failures.Load())
		}
	})
}
