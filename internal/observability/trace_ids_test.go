package observability

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func TestTraceIDsKeepIndependentRootsAndPropagatedParents(t *testing.T) {
	owner := New("publisher")
	t.Cleanup(func() { _ = owner.Shutdown(context.Background()) })
	tracer := owner.tracer()
	ctx, root := tracer.Start(t.Context(), "root")
	defer root.End()
	id := root.SpanContext().TraceID()
	if !root.SpanContext().IsValid() {
		t.Fatal("root lacks valid trace and span IDs")
	}
	_, independent := tracer.Start(t.Context(), "independent-root")
	defer independent.End()
	if !independent.SpanContext().IsValid() || independent.SpanContext().TraceID() == id {
		t.Fatal("independent root reused a trace ID or has invalid IDs")
	}
	_, child := tracer.Start(ctx, "child")
	defer child.End()
	if !child.SpanContext().IsValid() || child.SpanContext().TraceID() != id || child.SpanContext().SpanID() == root.SpanContext().SpanID() {
		t.Fatal("local child changed trace or reused span ID")
	}
	remote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1, 2, 3, 4, 5}, SpanID: trace.SpanID{6}, Remote: true})
	_, external := tracer.Start(trace.ContextWithRemoteSpanContext(t.Context(), remote), "remote-child")
	defer external.End()
	if !external.SpanContext().IsValid() || external.SpanContext().TraceID() != remote.TraceID() {
		t.Fatal("propagated parent ID was rewritten")
	}
}
