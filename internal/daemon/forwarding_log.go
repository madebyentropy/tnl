package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"strconv"

	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/relay"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
	"go.opentelemetry.io/otel/trace"
)

// only log validated ids and facts from the forwarding owners. never format a
// header, IP address, PROXY proof, TLS record or underlying error as text.
func forwardingLogFields(ctx context.Context, cause error) (context.Context, []slog.Attr) {
	var fields []slog.Attr
	addID := func(key, value, prefix string) {
		if opaqueid.Valid(value, prefix) {
			fields = append(fields, slog.String(key, value))
		}
	}
	addRelay := func(prefix, name, run, publisher string) {
		addID(prefix+"relay_run_id", run, opaqueid.RelayRunPrefix)
		addID(prefix+"publisher_connection_id", publisher, opaqueid.PublisherConnectionPrefix)
		if safeRelayName(name) {
			fields = append(fields, slog.String(prefix+"relay_id", name))
		}
	}
	addCause := func(prefix string, err error) {
		if rejection := ingress.PeerCarrierRejection(err); rejection != "" {
			fields = append(fields, slog.String(prefix+"peer_carrier_rejection", rejection))
		}
		if code := operatorlog.NativeCode(err); code != "" {
			fields = append(fields, slog.String(prefix+"native_code", code))
		}
		var stream *quic.StreamError
		if errors.As(err, &stream) {
			fields = append(fields, slog.Uint64(prefix+"quic_stream_code", uint64(stream.ErrorCode)), slog.Bool(prefix+"quic_stream_remote", stream.Remote))
		}
		var rejected *tunnel.ProtocolError
		if errors.As(err, &rejected) {
			fields = append(fields, slog.String(prefix+"protocol_code", string(rejected.Code)))
		}
	}
	var service, run, visitor, phase string
	var number uint64
	var span trace.SpanContext
	var operation, cleanup, copyResult error
	var lastProgress, trigger string
	var v *ingress.VisitorError
	var r *relay.ForwardingError
	switch {
	case errors.As(cause, &v):
		service, run, visitor, number = v.ForwardingScope()
		phase, operation, cleanup, span = v.ForwardingPhase(), v.ForwardingOperation(), v.ForwardingCleanup(), v.SpanContext()
		lastProgress, trigger = v.CloseProgress()
		copyResult = v.ForwardingCopyResult()
		fields = append(fields, slog.Bool("admitted", v.ForwardingAdmitted()),
			slog.String("guard_result", operatorlog.CauseClass(v.ForwardingGuard())),
			slog.Int64("elapsed_ms", v.ForwardingElapsed().Milliseconds()),
			slog.Bool("copy_methods_observed", v.ForwardingCopyMethodsObserved()))
		addCause("guard_", v.ForwardingGuard())
		if kind, until := v.ForwardingDeadline(); kind != "" && !until.IsZero() {
			fields = append(fields, slog.String("setup_deadline_kind", kind), slog.Int64("setup_deadline_unix_ms", until.UnixMilli()))
		}
		addID("ingress_run_id", v.IngressRunID(), opaqueid.IngressRunPrefix)
		sent, returned := v.Forwarded()
		fields = append(fields, slog.Int64("visitor_bytes_to_relay", sent), slog.Int64("bytes_to_visitor", returned))
		if packets, ok := v.PeerPackets(); ok {
			fields = appendPeerPacketLogFields(fields, packets)
		}
		if id := v.ClientHelloID(); id != [16]byte{} {
			fields = append(fields, slog.String("client_hello_id", hex.EncodeToString(id[:])))
		}
		attempts := v.RelayAttempts()
		fields = append(fields, slog.Int("relay_attempts", len(attempts)))
		for i, a := range attempts {
			// the last attempted relay has the same field names as its own log.
			prefix := ""
			if i+1 < len(attempts) {
				prefix = "attempt_" + strconv.Itoa(i+1) + "_"
			}
			addRelay(prefix, a.RelayID, a.RelayRunID, a.PublisherConnectionID)
			fields = append(fields, slog.Int(prefix+"connection_slot", a.Slot), slog.String(prefix+"step", a.Step),
				slog.Int64(prefix+"connection_assignment_revision", a.AssignmentRevision),
				slog.String(prefix+"attempt_result", operatorlog.CauseClass(a.Err)), slog.Int64(prefix+"attempt_ms", a.Elapsed.Milliseconds()),
				slog.Int64(prefix+"budget_ms", a.Budget.Milliseconds()), slog.Bool(prefix+"visitor_committed", a.Committed))
			addCause(prefix, a.Err)
			if timing := a.PeerAdmission; timing != (ingress.PeerAdmissionTimings{}) {
				fields = append(fields,
					slog.Int64(prefix+"peer_gate_ms", timing.Gate.Milliseconds()),
					slog.Int64(prefix+"peer_reservation_ms", timing.Reservation.Milliseconds()),
					slog.Int64(prefix+"peer_stream_open_ms", timing.Streams.Milliseconds()),
					slog.Int64(prefix+"peer_stream_create_ms", timing.Create.Milliseconds()),
					slog.Int64(prefix+"peer_introduction_ms", timing.Introduction.Milliseconds()),
					slog.Int64(prefix+"peer_acceptance_ms", timing.Acceptance.Milliseconds()))
			}
		}
	case errors.As(cause, &r):
		service, run, visitor, number = r.ForwardingScope()
		phase, operation, cleanup, span = r.ForwardingPhase(), r.ForwardingOperation(), r.ForwardingCleanup(), r.SpanContext()
		lastProgress, trigger = r.CloseProgress()
		copyResult = r.ForwardingCopyResult()
		fields = append(fields, slog.Bool("copy_methods_observed", r.ForwardingCopyMethodsObserved()))
		if peer, revision, mode := r.PeerScope(); peer != "" {
			addID("peer_id", peer, tunnelv1.IngressPeerPrefix)
			fields = append(fields, slog.String("forwarding_scope", "peer_connection"),
				slog.Uint64("peer_revision", revision), slog.String("peer_mode", string(mode)))
		}
		name, relayRun, publisher := r.RelayScope()
		addRelay("", name, relayRun, publisher)
		addID("ingress_run_id", r.IngressRunID(), opaqueid.IngressRunPrefix)
		step, elapsed := r.ForwardingStep()
		slot, revision := r.Assignment()
		sent, returned := r.Forwarded()
		fields = append(fields, slog.String("step", step), slog.Int64("elapsed_ms", elapsed.Milliseconds()),
			slog.Int("connection_slot", int(slot)), slog.Uint64("connection_assignment_revision", revision),
			slog.Int64("bytes_to_publisher", sent), slog.Int64("bytes_to_ingress", returned))
		if ack := r.AcceptedAt(); ack > 0 {
			fields = append(fields, slog.Int64("ack_ingress_ms", ack.Milliseconds()))
		}
		addCause("", operation)
		var opening *tunnel.OpeningError
		if errors.As(operation, &opening) {
			fields = append(fields, slog.String("stream_step", opening.Step))
		}
	default:
		return ctx, nil
	}
	// retain separate returning calls before their joined cleanup. errors.As
	// alone selects one marker and loses an independent opposite-direction cause.
	markers, truncated := copyCauseMarkers(copyResult)
	for i, marker := range markers {
		prefix := "copy_"
		if i > 0 {
			prefix += strconv.Itoa(i+1) + "_"
		}
		fields = append(fields, slog.String(prefix+"op", marker.operation), slog.String(prefix+"endpoint", marker.endpoint),
			slog.String(prefix+"direction", marker.direction), slog.String(prefix+"result", operatorlog.CauseClass(marker.cause)))
		addCause(prefix, marker.cause)
	}
	if truncated {
		fields = append(fields, slog.Bool("copy_causes_truncated", true))
	}
	if span.IsValid() {
		ctx = trace.ContextWithSpanContext(ctx, span)
	}
	addID("service_id", service, opaqueid.ServicePrefix)
	addID("service_run_id", run, opaqueid.ServiceRunPrefix)
	addID("visitor_connection_id", visitor, opaqueid.VisitorConnectionPrefix)
	if observability.ForwardingDiagnosticSample(visitor) {
		fields = append(fields, slog.Bool("diagnostic_sample", true))
	}
	if number != 0 {
		fields = append(fields, slog.Uint64("service_run_number", number))
	}
	fields = append(fields, slog.String("phase", phase), slog.String("operation_result", operatorlog.CauseClass(operation)), slog.String("cleanup_result", operatorlog.CauseClass(cleanup)))
	if lastProgress != "" {
		fields = append(fields, slog.String("last_progress", lastProgress), slog.String("close_trigger", trigger))
	}
	return ctx, fields
}

func appendPeerPacketLogFields(fields []slog.Attr, packets ingress.PeerPacketStats) []slog.Attr {
	names := [...]string{"relay_a", "relay_b", "direct"}
	fields = append(fields, slog.String("peer_selected_path", names[packets.SelectedPath]),
		slog.Uint64("socket_non_quic_queue_drops", packets.Socket.NonQUICQueueDrops),
		slog.Uint64("socket_ice_queue_drops", packets.Socket.ICEQueueDrops))
	for index, name := range names {
		stats, prefix := packets.Paths[index], "peer_"+name+"_"
		fields = append(fields,
			slog.Bool(prefix+"healthy", packets.Healthy[index]),
			slog.Uint64(prefix+"sent_frames", stats.SentFrames),
			slog.Uint64(prefix+"received_frames", stats.ReceivedFrames),
			slog.Uint64(prefix+"dropped_frames", stats.DroppedFrames),
			slog.Uint64(prefix+"queue_drops", stats.QueueDrops),
			slog.Uint64(prefix+"unanswered_probes", stats.UnansweredProbes))
	}
	return fields
}

type copyCauseMarker struct {
	operation, endpoint, direction string
	cause                          error
}

func copyCauseMarkers(cause error) ([]copyCauseMarker, bool) {
	var markers []copyCauseMarker
	nodes, truncated := 0, false
	var walk func(error, int)
	walk = func(err error, depth int) {
		if err == nil {
			return
		}
		if depth >= 32 || nodes >= 128 || len(markers) >= 8 {
			truncated = true
			return
		}
		nodes++
		if step, ok := err.(interface {
			ForwardingCopyOperation() (string, string, string)
		}); ok {
			op, end, dir := step.ForwardingCopyOperation()
			if validCopyOperationLabels(op, end, dir) {
				markers = append(markers, copyCauseMarker{op, end, dir, err})
				// the marker owns one returning call; unwrap only to classify
				// its cause, not to count that same call a second time.
				return
			}
		}
		switch wrapper := err.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapper.Unwrap() {
				walk(child, depth+1)
			}
		case interface{ Unwrap() error }:
			walk(wrapper.Unwrap(), depth+1)
		}
	}
	walk(cause, 0)
	return markers, truncated
}

func logForwardingClose(ctx context.Context, kind observability.DiagnosticKind, budget *operatorlog.Budget, diagnostic error) {
	suppressed, allowed := budget.Take(ctx, kind)
	if !allowed {
		return
	}
	ctx, fields := forwardingLogFields(ctx, diagnostic)
	operatorlog.Line(ctx, string(kind), append(fields, slog.Int64("suppressed", suppressed))...)
}

func safeRelayName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
