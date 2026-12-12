package tunnel

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// RetainedCapacity runs one reservation for a physical visitor's lifetime.
// duplicate callers can stop waiting without canceling the entered reservation.
// the role owner supplies authorization, identity lookup, and physical release.
type RetainedCapacity struct {
	ctx     context.Context
	cancel  context.CancelFunc
	reserve func(context.Context) error
	mu      sync.Mutex
	closed  bool
	done    chan struct{}
	result  error
}

// NewRetainedCapacity requires a live owner context and a reservation callback.
func NewRetainedCapacity(ctx context.Context, reserve func(context.Context) error) *RetainedCapacity {
	life, cancel := context.WithCancel(ctx)
	return &RetainedCapacity{ctx: life, cancel: cancel, reserve: reserve}
}

// Reserve retains the first callback's result and original request deadline.
// retirement cancels and joins that call even if duplicate callers have left.
func (e *RetainedCapacity) Reserve(ctx context.Context) error {
	e.mu.Lock()
	if e.closed || e.ctx.Err() != nil || ctx.Err() != nil {
		e.mu.Unlock()
		return errors.Join(&ProtocolError{Code: tunnelv1.Unavailable}, context.Cause(ctx), context.Cause(e.ctx))
	}
	first := e.done == nil
	if first {
		e.done = make(chan struct{})
	}
	done := e.done
	e.mu.Unlock()
	if first {
		call, finish := connectorControlCall(ctx, e.ctx)
		e.result = errors.Join(e.reserve(call), context.Cause(call), context.Cause(ctx), context.Cause(e.ctx))
		finish()
		e.result = errors.Join(e.result, context.Cause(ctx), context.Cause(e.ctx))
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			e.result = errors.Join(e.result, context.DeadlineExceeded)
		}
		close(done)
		return e.result
	}
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-e.ctx.Done():
		return context.Cause(e.ctx)
	case <-done:
		return errors.Join(e.result, context.Cause(ctx), context.Cause(e.ctx))
	}
}

// Close prevents new calls and joins the entered reservation. concurrent closes
// all wait for that same result; no callback can outlive physical retirement.
func (e *RetainedCapacity) Close() {
	e.mu.Lock()
	e.closed = true
	e.cancel()
	done := e.done
	e.mu.Unlock()
	if done != nil {
		<-done
	}
}
