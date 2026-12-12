package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
)

type copyCleanupStream struct {
	*peerSetupTestStream
	completed bool
}

func (s copyCleanupStream) Read(b []byte) (int, error) {
	if s.completed {
		return 0, io.EOF
	}
	return s.peerSetupTestStream.Read(b)
}

func TestPublicCopyGuardBoundsDeliveryCleanupAfterFence(t *testing.T) {
	for _, completed := range []bool{false, true} {
		t.Run(map[bool]string{false: "interrupted", true: "completed"}[completed], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				data, remoteData := net.Pipe()
				defer remoteData.Close()
				finish, remoteFinish := net.Pipe()
				defer remoteFinish.Close()
				public, visitor := net.Pipe()
				defer visitor.Close()
				copyDone := make(chan struct{})
				failure := errors.New("delivery reset cleanup failed")
				if completed {
					// both copy directions ended normally. retain graceful completion
					// rather than manufacturing a deadline failure during cleanup.
					close(copyDone)
				}
				delivery, err := peer.NewDeliveryConn(t.Context(),
					copyCleanupStream{&peerSetupTestStream{Conn: data, read: make(chan struct{}), resetErr: failure}, completed},
					copyCleanupStream{&peerSetupTestStream{Conn: finish, read: make(chan struct{})}, completed}, false, 7*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				// retain the production wrappers: the guard must fence through
				// backend ownership and http cancellation, not bypass their joins.
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				backend := httpCopyConn(onceCloseConn(delivery), cancel)
				started := time.Now()
				err = closeVisitorCopy(public, backend, copyDone)
				if elapsed := time.Since(started); elapsed != 0 {
					t.Error("copy guard extended its expired fence with graceful recovery", elapsed, err)
				}
				if completed {
					if err != nil {
						t.Fatal("normal copying lost graceful completion", err)
					}
				} else if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.Is(err, failure) {
					t.Fatal("forced cleanup lost the deadline or independent reset failure", err)
				}
				if ctx.Err() != context.Canceled || t.Context().Err() != nil {
					t.Fatal("cleanup lost HTTP cancellation or canceled the shared owner")
				}
				if repeated := backend.Close(); completed && repeated != nil || !completed && !errors.Is(repeated, failure) {
					t.Fatal("repeated cleanup lost its once-owned result", repeated)
				}
			})
		})
	}
}

func TestPendingHTTPCopyDrainStopsOnlyUnacknowledgedVisitors(t *testing.T) {
	for _, decision := range []string{"pending", "allowed", "denied"} {
		t.Run(decision, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				admissions, stop := context.WithCancel(t.Context())
				defer stop()
				done := make(chan struct{})
				denied := errors.New("capacity denied")
				var result error
				if decision != "pending" {
					if decision == "denied" {
						result = denied
					}
					close(done)
					stop()
				}
				started := time.Now()
				joined := make(chan error, 1)
				go func() {
					joined <- waitCopyCapacity(t.Context(), admissions.Done(), started.Add(time.Minute), done, &result)
				}()
				synctest.Wait()
				stop()
				err := <-joined
				if elapsed := time.Since(started); elapsed != 0 {
					t.Fatal("drain left pending admission alive until its original setup timeout", elapsed, err)
				}
				switch decision {
				case "pending":
					if !errors.Is(err, ErrServiceAdmission) {
						t.Fatal("drain did not stop unacknowledged admission", err)
					}
				case "allowed":
					if err != nil {
						t.Fatal("drain canceled already acknowledged visitor", err)
					}
				case "denied":
					if !errors.Is(err, ErrServiceAdmission) || !errors.Is(err, denied) {
						t.Fatal("drain hid the failed admission decision", err)
					}
				}
				if t.Context().Err() != nil {
					t.Fatal("pending drain canceled admitted visitor lifetime")
				}
			})
		})
	}
}
