//go:build js && wasm

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"syscall/js"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type fetchRequestBody struct {
	*bytes.Reader
	closes int
}

func TestFetchTransportDiagnosticDistinguishesLocalRejection(t *testing.T) {
	calls := 0
	fetch := js.FuncOf(func(_ js.Value, _ []js.Value) any { calls++; return js.Undefined() })
	defer fetch.Release()
	q, err := serviceaudit.NewQueue(t.Context(), serviceaudit.QueueConfig{
		MaxAttempts: 1,
		Report: func(ctx context.Context, _ serviceaudit.Batch) error {
			size := serviceaudit.MaxPayloadBytes + 1
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://control.example.test/audit", bytes.NewReader(bytes.Repeat([]byte("x"), size)))
			if err != nil {
				return err
			}
			serviceaudit.RecordReportRequest(ctx, request.ContentLength)
			_, err = (&fetchTransport{fetch: fetch.Value}).RoundTrip(request)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	q.Observe(serviceaudit.Observation{
		EventID: serviceaudit.NewID(), EventType: "http.decision", OccurredAt: time.Now(), ServiceKind: "service",
		ServiceID: "svc_0123456789ABCDEFGHIJKL", RunID: "srun_0123456789ABCDEFGHIJKL", RunNumber: 1,
		VisitorConnectionID: "vc_0123456789ABCDEFGHIJKL", Outcome: "allowed", SourceIP: "192.0.2.1",
	})
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	value := q.Diagnostic()
	if calls != 0 || value.Last == nil || value.Last.Stage != "body_limit" || value.Last.BodyBytes != serviceaudit.MaxPayloadBytes+1 ||
		value.Last.HostFetchInvoked == nil || *value.Last.HostFetchInvoked || value.Dropped != 1 {
		t.Fatal("local rejection was confused with host Fetch", value)
	}
}

func (body *fetchRequestBody) Close() error { body.closes++; return nil }

func TestFetchTransportRequestBodyBound(t *testing.T) {
	for _, size := range []int{0, chunkBytes, chunkBytes + 1, serviceaudit.MaxPayloadBytes, serviceaudit.MaxPayloadBytes + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := bytes.Repeat([]byte("x"), size)
			body := &fetchRequestBody{Reader: bytes.NewReader(data)}
			calls := 0
			var received js.Value
			fetch := js.FuncOf(func(_ js.Value, args []js.Value) any {
				calls++
				received = args[0].Call("arrayBuffer")
				return js.Global().Get("Promise").Call("resolve",
					js.Global().Get("Response").New("ok", map[string]any{"status": 200}))
			})
			defer fetch.Release()
			request, err := http.NewRequestWithContext(t.Context(), "POST", "https://control.example.test/v1/example", body)
			if err != nil {
				t.Fatal(err)
			}
			response, err := (&fetchTransport{fetch: fetch.Value}).RoundTrip(request)
			if body.closes != 1 {
				t.Fatal("request body was not closed exactly once", body.closes)
			}
			if size > serviceaudit.MaxPayloadBytes {
				if !errors.Is(err, errCapacity) || calls != 0 || response != nil {
					t.Fatal("oversized body reached Fetch or lost its capacity error", calls, err)
				}
				return
			}
			if err != nil || calls != 1 {
				t.Fatal("valid control body did not reach Fetch", calls, err)
			}
			defer response.Body.Close()
			if _, err := io.ReadAll(response.Body); err != nil {
				t.Fatal(err)
			}
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}
			buffer, err := await(received)
			if err != nil {
				t.Fatal(err)
			}
			value := js.Global().Get("Uint8Array").New(buffer)
			actual := make([]byte, value.Get("byteLength").Int())
			if js.CopyBytesToGo(actual, value) != size || !bytes.Equal(actual, data) {
				t.Fatal("Fetch request body was truncated or changed")
			}
		})
	}
}

func TestFetchTransportDeliversFullPublisherAuditBatch(t *testing.T) {
	const service = "svc_0123456789ABCDEFGHIJKL"
	const run = "srun_0123456789ABCDEFGHIJKL"
	batch := serviceaudit.Batch{}
	for range serviceaudit.MaxBatch {
		batch.Events = append(batch.Events, serviceaudit.Observation{
			EventID: serviceaudit.NewID(), ServiceID: service, ServiceKind: "service",
			EventType: "http.decision", OccurredAt: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
			RunID: run, RunNumber: 7, VisitorConnectionID: "vc_0123456789ABCDEFGHIJKL",
			SourceIP: "192.0.2.1", Outcome: "allowed",
		})
	}
	events, err := serviceaudit.APIObservations(batch)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(controlv1.ServiceRunObservations{Events: events, RunNumber: 7})
	if err != nil || len(payload) <= chunkBytes || len(payload) > serviceaudit.MaxPayloadBytes {
		t.Fatal("audit fixture does not exercise a valid multi-chunk request", len(payload), err)
	}
	var calls atomic.Int32
	var bodies []js.Value
	fetch := js.FuncOf(func(_ js.Value, args []js.Value) any {
		calls.Add(1)
		bodies = append(bodies, args[0].Call("arrayBuffer"))
		response := js.Global().Get("Response").New(`{"accepted":256,"duplicates":0}`,
			map[string]any{"status": 200, "headers": map[string]any{"Content-Type": "application/json"}})
		return js.Global().Get("Promise").Call("resolve", response)
	})
	defer fetch.Release()
	client, err := control.New("https://control.example.test", &http.Client{
		Transport: &fetchTransport{fetch: fetch.Value},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	report := func(ctx context.Context, batch serviceaudit.Batch) error {
		return client.ReportServiceRunObservations(ctx, service, run, 7, "test-run-token", batch)
	}
	if err := report(t.Context(), batch); err != nil {
		t.Fatal("valid audit batch did not reach host Fetch", err)
	}
	var dropped atomic.Uint64
	queue, err := serviceaudit.NewQueue(t.Context(), serviceaudit.QueueConfig{
		FlushInterval: time.Hour, Report: report, Dropped: func(n uint64) { dropped.Add(n) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queue.Close(context.Background()); err != nil {
			t.Error("audit queue did not join", err)
		}
	})
	for _, event := range batch.Events {
		if !queue.Observe(event) {
			t.Fatal("queue rejected a valid event")
		}
	}
	if err := queue.Close(t.Context()); err != nil {
		t.Fatal("audit flush failed before publication shutdown", err)
	}
	if calls.Load() != 2 || dropped.Load() != 0 {
		t.Fatal("audit delivery retried or dropped a valid batch", calls.Load(), dropped.Load())
	}
	summary := queue.Diagnostic()
	if summary.Last == nil || summary.Last.BodyBytes != int64(len(payload)) || summary.Last.HTTPStatus != 200 ||
		summary.Last.HostFetchInvoked == nil || !*summary.Last.HostFetchInvoked || summary.Delivered != serviceaudit.MaxBatch {
		t.Fatal("portable delivery diagnostic did not match actual Fetch", summary)
	}
	for _, body := range bodies {
		buffer, err := await(body)
		if err != nil {
			t.Fatal(err)
		}
		value := js.Global().Get("Uint8Array").New(buffer)
		data := make([]byte, value.Get("byteLength").Int())
		if js.CopyBytesToGo(data, value) != len(payload) || !bytes.Equal(data, payload) {
			t.Fatal("audit body changed while crossing Fetch")
		}
	}
}
