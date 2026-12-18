package state

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMixedStartupOverlapRequiresLiveTransactions(t *testing.T) {
	for _, reporting := range []bool{false, true} {
		name := "watches-and-renewals"
		if reporting {
			name = "with-reports"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			a := new(mixedPublisherActivity)
			b := a.armOverlap(0, 1, "register", reporting)
			defer b.disarm()
			ctx = context.WithValue(ctx, mixedActivityContextKey{}, a)
			tracer := &mixedWorkflowTracer{queryDelayTracer: &queryDelayTracer{connectionTracer: new(connectionTracer)}}
			begin := pgx.TraceQueryEndData{CommandTag: pgconn.NewCommandTag("BEGIN")}
			probe := context.WithValue(ctx, mixedOverlapContextKey{}, mixedOverlapCall{barrier: b, kind: "renewal"})
			tracer.TraceQueryEnd(probe, nil, pgx.TraceQueryEndData{CommandTag: pgconn.NewCommandTag("SELECT 1")})
			tracer.TraceQueryEnd(probe, nil, pgx.TraceQueryEndData{CommandTag: begin.CommandTag, Err: errors.New("begin failed")})
			// an audit before the scheduled renewal must not wait for its timer.
			b.begin(ctx, "audit")
			if len(b.begun) != 0 || a.overlapWatchPending() {
				t.Fatal("activity rendezvous began before a scheduled renewal")
			}
			finished := make(chan string, len(b.required))
			var workers sync.WaitGroup
			defer func() {
				b.disarm()
				cancel()
				workers.Wait()
			}()
			call := func(kind string, results *[]mixedWorkflowResult) {
				workers.Go(func() {
					mixedActivityCall(ctx, results, kind, time.Second, func(call context.Context) error {
						tracer.TraceQueryEnd(call, nil, begin)
						return nil
					})
					finished <- kind
				})
			}
			call("renewal", &a.renewals)
			select {
			case <-b.renewal:
			case <-ctx.Done():
				t.Fatal(context.Cause(ctx))
			}
			if !a.overlapWatchPending() {
				t.Fatal("scheduled renewal did not request an observable watch recheck")
			}
			call("watch-recheck", &a.watches)
			if reporting {
				call("audit", &a.audits)
			}
			if err := b.await(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case kind := <-finished:
				t.Fatalf("%s transaction finished before sibling startup", kind)
			default:
			}
			workflows := make([]mixedWorkflowResult, 2)
			workflows[1].stage(ctx, b.stage, time.Second, func(call context.Context) error {
				call = context.WithValue(call, mixedOverlapContextKey{}, mixedOverlapCall{barrier: b, kind: "startup"})
				tracer.TraceQueryEnd(call, nil, begin)
				return nil
			})
			workers.Wait()
			if err := b.verify(workflows); err != nil {
				t.Fatal(err)
			}
			if len(b.begun) != len(b.required)+1 || a.overlapWatchPending() {
				t.Fatal("startup did not release exactly the required live transactions")
			}
			// a later successful call cannot substitute for the coordinated one.
			a.renewals[0].stages["renewal"] = mixedStageResult{attempted: true, started: time.Now(), elapsed: time.Millisecond}
			if err := b.verify(workflows); err == nil {
				t.Fatal("nonoverlapping renewal qualified as startup activity")
			}
		})
	}
}

func TestMixedStartupOverlapRetainsFailureAndReleasesPeers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	a := new(mixedPublisherActivity)
	b := a.armOverlap(0, 1, "initial-prepare", true)
	defer b.disarm()
	ctx = context.WithValue(ctx, mixedActivityContextKey{}, a)
	done := make(chan struct{})
	defer func() {
		b.disarm()
		cancel()
		<-done
	}()
	go func() {
		defer close(done)
		mixedActivityCall(ctx, &a.renewals, "renewal", time.Second, func(call context.Context) error {
			mixedOverlapTransaction(call)
			return nil
		})
	}()
	select {
	case <-b.renewal:
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
	}
	failure := errors.Join(context.Canceled, errors.New("audit rollback failed"))
	mixedActivityCall(ctx, &a.audits, "audit", time.Second, func(context.Context) error { return failure })
	if err := b.await(ctx); err != failure {
		t.Fatalf("barrier lost the independent failure: %v", err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("failed activity left a peer transaction at the barrier")
	}
	// a later successful report must not remove the earlier failure.
	mixedActivityCall(ctx, &a.audits, "audit", time.Second, func(context.Context) error { return nil })
	totals := summarizeMixedStage(a.audits, "audit")
	if totals.offered != 2 || totals.failed != 1 || totals.completed != 1 || totals.canceled != 0 {
		t.Fatalf("overlap activity lost a failed request: %+v", totals)
	}
}

func TestMixedStartupOverlapCancellationAndShutdown(t *testing.T) {
	t.Run("wait-canceled", func(t *testing.T) {
		a := new(mixedPublisherActivity)
		b := a.armOverlap(0, 1, "initial-prepare", false)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := b.await(ctx); err != context.Canceled {
			t.Fatal("barrier did not preserve its deadline or cancellation", err)
		}
		b.disarm()
		if a.overlapCall("").barrier != nil {
			t.Fatal("canceled startup retained its activity barrier")
		}
	})
	t.Run("activity-stopped", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		a := &mixedPublisherActivity{stop: make(chan struct{})}
		b := a.armOverlap(0, 1, "recovery-prepare", false)
		defer a.join()
		a.workers.Go(func() { b.begin(ctx, "renewal") })
		select {
		case <-b.renewal:
		case <-ctx.Done():
			t.Fatal(context.Cause(ctx))
		}
		a.join()
		a.join()
		if err := b.await(ctx); err == nil {
			t.Fatal("activity shutdown qualified as successful startup overlap")
		}
		b.disarm()
	})
}
