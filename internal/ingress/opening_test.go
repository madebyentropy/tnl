package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type setupCompletionConn struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
	write    func([]byte) (int, error)
}

func (c *setupCompletionConn) Write(p []byte) (int, error) { return c.write(p) }
func (c *setupCompletionConn) SetDeadline(at time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = at
	return nil
}

func TestSetupCompleteWriteOutlivesAlternateDeadline(t *testing.T) {
	for _, scenario := range []string{"complete", "partial", "zero", "complete_error", "overall_deadline", "canceled", "metadata"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				total := time.Second
				if scenario == "overall_deadline" {
					total = 275 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), total)
				defer cancel()
				attempt, stop := context.WithTimeout(ctx, 250*time.Millisecond)
				defer stop()
				writes := 0
				conn := &setupCompletionConn{write: func(p []byte) (int, error) {
					writes++
					if writes == 1 && scenario != "metadata" {
						return len(p), nil
					}
					time.Sleep(301 * time.Millisecond)
					switch scenario {
					case "partial":
						return 7, context.DeadlineExceeded
					case "zero":
						return 0, context.DeadlineExceeded
					case "complete_error":
						return len(p), io.ErrClosedPipe
					case "canceled":
						cancel()
					}
					return len(p), nil
				}}
				prefix := make([]byte, 1801)
				written, err := writeSetup(ctx, attempt, conn, []byte("proxy"), prefix)
				synctest.Wait()
				switch scenario {
				case "complete":
					if err != nil || written != int64(len(prefix)) {
						t.Fatal("complete committed write was rejected by alternate timeout", written, err)
					}
				case "partial":
					if written != 7 || !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("partial commitment or write failure lost", written, err)
					}
				case "zero", "metadata":
					if written != 0 || !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("uncommitted timeout became successful", written, err)
					}
				case "complete_error":
					if written != int64(len(prefix)) || !errors.Is(err, io.ErrClosedPipe) {
						t.Fatal("complete write lost independent failure", written, err)
					}
				case "overall_deadline":
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("overall deadline was ignored", err)
					}
				case "canceled":
					if !errors.Is(err, context.Canceled) {
						t.Fatal("overall cancellation was ignored", err)
					}
				}
				conn.mu.Lock()
				defer conn.mu.Unlock()
				if !conn.deadline.IsZero() {
					t.Fatal("deadline callback was not joined before clearing", conn.deadline)
				}
			})
		})
	}
}
