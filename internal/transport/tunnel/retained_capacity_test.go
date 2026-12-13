package tunnel

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestRetainedCapacityDuplicateCancellationKeepsEnteredResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		failure := errors.New("reservation denied")
		var calls atomic.Int32
		owner := NewRetainedCapacity(t.Context(), func(ctx context.Context) error {
			calls.Add(1)
			close(entered)
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-release:
				return failure
			}
		})
		defer owner.Close()
		first := make(chan error, 1)
		go func() { first <- owner.Reserve(tunnelContext(t)) }()
		<-entered
		ctx, cancel := context.WithCancel(tunnelContext(t))
		second := make(chan error, 1)
		go func() { second <- owner.Reserve(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-second; !errors.Is(err, context.Canceled) {
			t.Fatal("duplicate wait ignored caller cancellation", err)
		}
		select {
		case err := <-first:
			t.Fatal("duplicate cancellation ended the reservation", err)
		default:
		}
		unblock()
		if err := <-first; !errors.Is(err, failure) {
			t.Fatal("first caller lost its reservation result", err)
		}
		if err := owner.Reserve(tunnelContext(t)); !errors.Is(err, failure) || calls.Load() != 1 {
			t.Fatal("duplicate retried or replaced the retained result", err, calls.Load())
		}
	})
}

func TestRetainedCapacityCanceledDuplicateDoesNotReplaceCompletedResult(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "accepted", true: "denied"}[failed], func(t *testing.T) {
			var decision error
			if failed {
				decision = errors.New("reservation denied")
			}
			var calls atomic.Int32
			owner := NewRetainedCapacity(t.Context(), func(context.Context) error {
				calls.Add(1)
				return decision
			})
			defer owner.Close()
			if err := owner.Reserve(tunnelContext(t)); !errors.Is(err, decision) {
				t.Fatal("first reservation changed its result", err)
			}
			cause := errors.New("duplicate visitor stopped")
			ctx, cancel := context.WithCancelCause(tunnelContext(t))
			cancel(cause)
			if err := owner.Reserve(ctx); !errors.Is(err, cause) {
				t.Fatal("canceled duplicate lost its caller's cause", err)
			}
			if err := owner.Reserve(tunnelContext(t)); !errors.Is(err, decision) || calls.Load() != 1 {
				t.Fatal("duplicate cancellation replaced or retried the completed reservation", err, calls.Load())
			}
		})
	}
}

func TestRetainedCapacityRetirementJoinsCallbackAndPreservesFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		failure := errors.New("reservation cleanup failed")
		owner := NewRetainedCapacity(t.Context(), func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return failure
		})
		result := make(chan error, 1)
		go func() { result <- owner.Reserve(tunnelContext(t)) }()
		<-entered
		closed := make(chan struct{}, 2)
		for range 2 {
			go func() { owner.Close(); closed <- struct{}{} }()
		}
		<-canceled
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("retirement returned before its callback joined")
		default:
		}
		unblock()
		for range 2 {
			<-closed
		}
		if err := <-result; !errors.Is(err, failure) || !errors.Is(err, context.Canceled) {
			t.Fatal("retirement hid the entered failure", err)
		}
		if err := owner.Reserve(tunnelContext(t)); err == nil {
			t.Fatal("retired reservation reopened")
		}
	})
}
