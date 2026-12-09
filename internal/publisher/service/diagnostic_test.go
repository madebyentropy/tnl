package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestDiagnosticObserverIsBoundedSafeAndCannotReplaceFailure(t *testing.T) {
	var values []Diagnostic
	sink := newDiagnosticSink(func(value Diagnostic) { values = append(values, value); panic("secret observer") })
	sink.bind("srun_0123456789ABCDEFGHIJKLM")
	cause := errors.Join(context.DeadlineExceeded, errors.New("secret provider"))
	sink.finish(t.Context(), "visitors", cause)
	if len(values) != 1 || values[0].Result != "deadline" || values[0].NativeCode != "deadline" || values[0].Sequence != 1 {
		t.Fatal("observer lost safe failure classification", values)
	}
	for range 100 {
		sink.emit(t.Context(), Diagnostic{Kind: "visitor", Phase: "visitor_tls", Result: "reset", NativeCode: "ECONNRESET"})
	}
	if len(values) != 9 {
		t.Fatal("visitor observations exceeded burst bound", len(values))
	}
	// lifecycle completion is retained independently of the visitor budget.
	sink.finish(t.Context(), "completed", syscall.ECONNRESET)
	if values[len(values)-1].Phase != "completed" {
		t.Fatal("visitor budget hid terminal result")
	}
	wire, err := json.Marshal(values)
	if err != nil || strings.Contains(string(wire), "secret") {
		t.Fatal("observer exposed private causes", err)
	}
}

func TestDiagnosticObserverSerializesDeliveryAndBoundsHealthySamples(t *testing.T) {
	var values []Diagnostic
	sink := newDiagnosticSink(func(value Diagnostic) { values = append(values, value) })
	var workers sync.WaitGroup
	for range 20 {
		workers.Go(func() { sink.finish(t.Context(), "audit", nil) })
	}
	workers.Wait()
	for i, value := range values {
		if value.Sequence != uint64(i+1) {
			t.Fatal("concurrent diagnostic delivery reordered sequence")
		}
	}
	for range 100 {
		sink.emit(t.Context(), Diagnostic{Kind: "visitor", Phase: "serve_http", Result: "ok", Sampled: true})
	}
	if len(values) != 22 {
		t.Fatal("healthy-control observations exceeded their separate burst budget", len(values))
	}
}

func TestServiceDiagnosticPhasesRetainRunAndJoinedCleanup(t *testing.T) {
	config, _ := lifecycleFixture(t)
	config.Connect = func(context.Context, *Bound, uint8, ConnectOptions) (SlotSession, error) {
		return &heldSlot{stopped: make(chan struct{})}, nil
	}
	ready := make(chan struct{})
	config.Ready = func() error { close(ready); return nil }
	var mu sync.Mutex
	var values []Diagnostic
	config.ObserveDiagnostic = func(value Diagnostic) { mu.Lock(); values = append(values, value); mu.Unlock() }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Publish(ctx, config) }()
	serviceHTTPAwait(t, ready)
	cancel()
	_ = serviceHTTPAwait(t, done)
	mu.Lock()
	defer mu.Unlock()
	seen := make(map[string]bool)
	for _, value := range values {
		seen[value.Phase] = true
		if value.Phase != "starting" && value.RunID == "" {
			t.Fatal("phase lost exact run", value.Phase)
		}
		if value.ShutdownDeadlineMS != 0 && value.ShutdownDeadlineMS > time.Now().Add(11*time.Second).UnixMilli() {
			t.Fatal("diagnostics extended shutdown")
		}
	}
	for _, phase := range []string{"starting", "prepared", "ready", "shutdown_requested", "visitors", "relay_control", "audit", "close_run", "completed"} {
		if !seen[phase] {
			t.Fatal("missing joined phase", phase)
		}
	}
	if values[len(values)-1].Phase != "completed" {
		t.Fatal("terminal observation preceded cleanup")
	}
}
