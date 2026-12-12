package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/failure/diagnostic"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type publicVisitorDiagnosticKey struct{}

type publicVisitorDiagnostic struct {
	header                                                tunnelv1.ServiceForwardingHeader
	transport                                             tunnel.Transport
	step                                                  string
	started                                               time.Time
	tls, setup                                            time.Duration
	cause                                                 error
	refusal                                               string
	used, limit                                           int
	summaryBudget                                         *operatorlog.Budget
	packets                                               *peer.Endpoint
	socket                                                *peer.Socket
	httpReceived, capacityRequested, capacityAcknowledged atomic.Bool
}

// a persistent outage must not turn every browser console or native publisher
// log into a copy of the visitor request stream. ordinary successes are silent.
var publicVisitorLogBudget = operatorlog.NewBudget(1, 8)
var publicHTTPLogBudget = operatorlog.NewBudget(1, 8)

func recordHTTPRefusal(ctx context.Context, reason string, used, limit int) {
	if d, _ := ctx.Value(publicVisitorDiagnosticKey{}).(*publicVisitorDiagnostic); d != nil {
		d.refusal, d.used, d.limit = reason, used, limit
	}
}

func (d *publicVisitorDiagnostic) budget(ctx context.Context, debug *operatorlog.Budget) *operatorlog.Budget {
	if !operatorlog.ClientDebug(ctx) && d.summaryBudget != nil {
		return d.summaryBudget
	}
	return debug
}

func routinePublicDisconnect(err error) bool {
	// an owned failure remains a failure even when its cause is an EOF or reset.
	if _, classified := diagnostic.CodeOf(err); classified {
		return false
	}
	switch err {
	case context.Canceled, io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe, net.ErrClosed, syscall.ECONNRESET, syscall.EPIPE, syscall.ECONNABORTED:
		return true
	}
	switch cause := err.(type) {
	case interface{ Unwrap() []error }:
		children := cause.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !routinePublicDisconnect(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return routinePublicDisconnect(cause.Unwrap())
	}
	return false
}

// markPublicVisitor records a completed owner transition on this stream's goroutine.
func markPublicVisitor(ctx context.Context, step string) {
	if d, _ := ctx.Value(publicVisitorDiagnosticKey{}).(*publicVisitorDiagnostic); d != nil {
		d.step = step
	}
}

func (d *publicVisitorDiagnostic) finish(ctx context.Context, err error) {
	if d.cause != nil {
		err = errors.Join(err, d.cause)
	}
	// portable diagnostics also retain routine disconnects; presentation's
	// quiet-console policy cannot erase their exact visitor milestones.
	sampled := observability.ForwardingDiagnosticSample(d.header.VisitorConnectionID)
	if sink, _ := ctx.Value(diagnosticKey{}).(*diagnosticSink); sink != nil &&
		(err != nil || d.setup >= time.Second || sampled) {
		value := Diagnostic{Kind: "visitor", Phase: d.step, RunID: d.header.ServiceRunID,
			VisitorConnectionID: d.header.VisitorConnectionID, PublisherConnectionID: d.header.PublisherConnectionID,
			RelayRunID: d.header.RelayRunID, Result: operatorlog.CauseClass(err), NativeCode: operatorlog.NativeCode(err),
			ElapsedMS: time.Since(d.started).Milliseconds(), TLSCompleted: d.tls != 0,
			HTTPRequestReceived: d.httpReceived.Load(), CapacityRequested: d.capacityRequested.Load(),
			CapacityAcknowledged: d.capacityAcknowledged.Load()}
		value.Sampled = sampled
		if d.header.PublicService != nil {
			value.IngressRunID = d.header.PublicService.IngressRunID
		}
		sink.emit(ctx, value)
	}
	if (err == nil && d.setup < time.Second && !sampled) || failure.Only(err, context.Canceled) {
		return
	}
	summary := "tnl: A visitor connection could not be served."
	var denied *tunnel.ProtocolError
	switch {
	case d.refusal == "draining" && (failure.Only(err, ErrPrivateStream) ||
		errors.As(err, &denied) && failure.Only(err, denied)):
		summary = ""
	case d.limit != 0:
		summary = fmt.Sprintf("tnl: Visitor setup limit reached (%s: %d/%d).", d.refusal, d.used, d.limit)
	case d.cause == nil && routinePublicDisconnect(err):
		summary = ""
	case err == nil:
		summary = ""
	}
	if summary == "" && !operatorlog.ClientDebug(ctx) {
		return
	}
	suppressed, allowed := d.budget(ctx, publicVisitorLogBudget).Take(ctx, observability.PublisherVisitorClose)
	if !allowed {
		return
	}
	ctx = observability.ExtractWireTrace(ctx, d.header.TraceContext)
	fields := []slog.Attr{
		slog.String("visitor_connection_id", d.header.VisitorConnectionID),
		slog.String("service_run_id", d.header.ServiceRunID),
		slog.String("publisher_connection_id", d.header.PublisherConnectionID),
		slog.String("relay_run_id", d.header.RelayRunID),
		slog.String("ingress_run_id", d.header.PublicService.IngressRunID),
		slog.Int("connection_slot", int(d.header.ConnectionSlot)),
		slog.Uint64("connection_assignment_revision", d.header.ConnectionAssignmentRevision),
		slog.String("transport", string(d.transport)),
		slog.String("step", d.step), slog.String("result", operatorlog.CauseClass(err)),
		slog.Int64("elapsed_ms", time.Since(d.started).Milliseconds()),
		slog.Int64("suppressed", suppressed),
		slog.Bool("diagnostic_sample", sampled),
		slog.Bool("tls_completed", d.tls != 0),
		slog.Bool("http_request_received", d.httpReceived.Load()),
		slog.Bool("capacity_requested", d.capacityRequested.Load()),
		slog.Bool("capacity_acknowledged", d.capacityAcknowledged.Load()),
	}
	if code := operatorlog.NativeCode(err); code != "" {
		fields = append(fields, slog.String("native_code", code))
	}
	if d.tls != 0 {
		fields = append(fields, slog.Int64("tls_done_ms", d.tls.Milliseconds()))
	}
	if d.setup != 0 {
		fields = append(fields, slog.Int64("setup_done_ms", d.setup.Milliseconds()))
	}
	if errors.As(err, &denied) {
		fields = append(fields, slog.String("protocol_code", string(denied.Code)))
	}
	if d.refusal != "" {
		fields = append(fields, slog.String("admission_reason", d.refusal))
	}
	if d.limit != 0 {
		fields = append(fields, slog.Int("used", d.used), slog.Int("limit", d.limit))
	}
	if d.packets != nil {
		// these are cumulative peer counters at visitor completion, not counts
		// attributed to this visitor. never inspect packets or endpoint keys.
		names := [...]string{"relay_a", "relay_b", "direct"}
		fields = append(fields, slog.String("peer_selected_path", names[d.packets.LastSelectedPath()]))
		for index, name := range names {
			stats := d.packets.Stats(index)
			prefix := "peer_" + name + "_"
			fields = append(fields,
				slog.Bool(prefix+"healthy", d.packets.PathHealthy(index)),
				slog.Uint64(prefix+"sent_frames", stats.SentFrames),
				slog.Uint64(prefix+"received_frames", stats.ReceivedFrames),
				slog.Uint64(prefix+"dropped_frames", stats.DroppedFrames),
				slog.Uint64(prefix+"queue_drops", stats.QueueDrops),
				slog.Uint64(prefix+"unanswered_probes", stats.UnansweredProbes))
		}
	}
	if d.socket != nil {
		stats := d.socket.Stats()
		fields = append(fields,
			slog.Uint64("socket_non_quic_queue_drops", stats.NonQUICQueueDrops),
			slog.Uint64("socket_ice_queue_drops", stats.ICEQueueDrops))
	}
	operatorlog.ClientLine(ctx, summary, "publisher visitor", fields...)
}

func (d *publicVisitorDiagnostic) observeHTTP(ctx context.Context, result observability.PublisherHTTPCompletion) {
	slowHeaders := result.HeadersAfter >= time.Second || !result.HeadersStarted && result.Elapsed >= time.Second
	if !slowHeaders && result.Err == nil && result.Status < 500 {
		return
	}
	summary := "tnl: A request could not be completed."
	switch {
	case result.Status >= 500 && result.ResponseOrigin == "local_service":
		summary = fmt.Sprintf("tnl: The local app returned HTTP %d.", result.Status)
	case result.Status == 502:
		summary = fmt.Sprintf("tnl: The request to the local app failed (HTTP %d).", result.Status)
	case result.Status >= 500:
		summary = fmt.Sprintf("tnl: The request failed (HTTP %d).", result.Status)
	case routinePublicDisconnect(result.Err):
		summary = ""
	case result.Err == nil:
		summary = ""
	}
	if summary == "" && !operatorlog.ClientDebug(ctx) {
		return
	}
	suppressed, allowed := d.budget(ctx, publicHTTPLogBudget).Take(ctx, observability.PublisherHTTPAbort)
	if !allowed {
		return
	}
	progress := "request_received"
	if result.ApplicationEntered {
		progress = "application_entered"
	}
	if result.HeadersStarted {
		progress = "response_headers_started"
	}
	var ending string
	switch {
	case result.Err != nil && ctx.Err() != nil:
		ending = "request_context_ended"
	case result.Err != nil:
		ending = "request_error"
	default:
		ending = "handler_returned"
	}
	fields := []slog.Attr{slog.String("visitor_connection_id", d.header.VisitorConnectionID), slog.String("service_run_id", d.header.ServiceRunID),
		slog.String("publisher_connection_id", d.header.PublisherConnectionID), slog.Uint64("request_number", result.RequestNumber),
		slog.String("last_progress", progress), slog.String("close_trigger", ending), slog.String("result", operatorlog.CauseClass(result.Err)),
		slog.String("response_origin", result.ResponseOrigin),
		slog.Int64("elapsed_ms", result.Elapsed.Milliseconds()), slog.Int64("suppressed", suppressed)}
	if code, ok := diagnostic.CodeOf(result.Err); ok {
		fields = append(fields, slog.String("code", string(code)))
	}
	if result.HeadersStarted {
		fields = append(fields, slog.Int("status", result.Status), slog.Int64("headers_ms", result.HeadersAfter.Milliseconds()))
	}
	operatorlog.ClientLine(ctx, summary, "publisher http request", fields...)
}
