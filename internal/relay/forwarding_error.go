package relay

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"go.opentelemetry.io/otel/trace"
)

// ForwardingError retains one validated forwarding header's scope and the
// separate copy and final-close results. it grants no visitor permission.
type ForwardingError struct {
	service, run, visitor      string
	number                     uint64
	phase                      string
	operation, copyResult      error
	cleanup, result            error
	copyMethodsObserved        bool
	relay, relayRun, publisher string
	step                       string
	elapsed                    time.Duration
	span                       trace.SpanContext
	ingressRun                 string
	slot                       uint8
	assignmentRevision         uint64
	sent, returned             int64
	acknowledged               time.Duration
	closeTrigger               string
	peer                       string
	peerRevision               uint64
	peerMode                   tunnelv1.ServicePeerMode
}

func newForwardingDiagnostic(ctx trace.SpanContext, h tunnelv1.ServiceForwardingHeader) ForwardingError {
	d := ForwardingError{
		span: ctx, service: h.ServiceID, run: h.ServiceRunID, number: h.RunNumber,
		relay: h.RelayID, relayRun: h.RelayRunID, publisher: h.PublisherConnectionID,
		visitor: h.VisitorConnectionID, step: "admit", phase: "open",
		slot: h.ConnectionSlot, assignmentRevision: h.ConnectionAssignmentRevision,
	}
	if h.PublicService != nil {
		d.ingressRun = h.PublicService.IngressRunID
	}
	if h.Kind == tunnelv1.ServicePeerCarrierStream {
		d.peer, d.peerRevision, d.peerMode = h.Peer.PeerID, h.Peer.Revision, h.Peer.Mode
		// sideband reservations name visitors, but the operation belongs to the
		// shared connection. never borrow one visitor's diagnostic identity.
		d.visitor = ""
	}
	return d
}

func (e *ForwardingError) PeerScope() (string, uint64, tunnelv1.ServicePeerMode) {
	return e.peer, e.peerRevision, e.peerMode
}

func (e *ForwardingError) SpanContext() trace.SpanContext { return e.span }

func (e *ForwardingError) RelayScope() (string, string, string) {
	return e.relay, e.relayRun, e.publisher
}
func (e *ForwardingError) ForwardingStep() (string, time.Duration) { return e.step, e.elapsed }
func (e *ForwardingError) IngressRunID() string                    { return e.ingressRun }
func (e *ForwardingError) Assignment() (uint8, uint64)             { return e.slot, e.assignmentRevision }
func (e *ForwardingError) AcceptedAt() time.Duration               { return e.acknowledged }
func (e *ForwardingError) Forwarded() (int64, int64)               { return e.sent, e.returned }

func (e *ForwardingError) CloseProgress() (string, string) {
	if e.acknowledged == 0 {
		return "", ""
	}
	progress := "relay_ack"
	if e.sent > 0 {
		// ingress-to-publisher wire bytes on this hop include PROXY metadata.
		progress = "ingress_bytes_forwarded"
	}
	if e.returned > 0 {
		progress = "publisher_bytes_forwarded"
	}
	return progress, e.closeTrigger
}

func (e *ForwardingError) Error() string {
	if e.peer != "" {
		return "relay: peer connection forwarding failed"
	}
	return "relay: visitor forwarding failed"
}
func (e *ForwardingError) GoString() string { return e.Error() }
func (e *ForwardingError) Unwrap() error    { return e.result }

func (e *ForwardingError) ForwardingScope() (service, run, visitor string, number uint64) {
	return e.service, e.run, e.visitor, e.number
}

func (e *ForwardingError) ForwardingPhase() string             { return e.phase }
func (e *ForwardingError) ForwardingOperation() error          { return e.operation }
func (e *ForwardingError) ForwardingCopyResult() error         { return e.copyResult }
func (e *ForwardingError) ForwardingCleanup() error            { return e.cleanup }
func (e *ForwardingError) ForwardingCopyMethodsObserved() bool { return e.copyMethodsObserved }

func (e *ForwardingError) finish(operation error) error {
	if operation == nil && e.cleanup == nil {
		return nil
	}
	e.operation = operation
	e.result = errors.Join(operation, e.cleanup)
	return e
}

type copyEndpoint uint8

const (
	copyIngress copyEndpoint = iota + 1
	copyPublisher
)

type copyOperation = streamcopy.Operation

const (
	copyRead       = streamcopy.Read
	copyWrite      = streamcopy.Write
	copyHalfClose  = streamcopy.HalfClose
	copyAbortClose = streamcopy.AbortClose
)

// copyOperationError identifies the returning copy-interface call, not an
// inferred native syscall. the original cause and its classification are intact.
type copyOperationError struct {
	operation copyOperation
	endpoint  copyEndpoint
	cause     error
}

func (*copyOperationError) Error() string      { return "stream copy operation failed" }
func (*copyOperationError) Code() string       { return "relay.copy_operation_failed" }
func (e *copyOperationError) GoString() string { return e.Error() }
func (e *copyOperationError) Unwrap() error    { return e.cause }

func (e *copyOperationError) ForwardingCopyOperation() (operation, endpoint, direction string) {
	switch e.operation {
	case copyRead:
		operation = "read"
	case copyWrite:
		operation = "write"
	case copyHalfClose:
		operation = "half_close"
	case copyAbortClose:
		operation = "copy_abort_close"
	}
	if e.endpoint == copyIngress {
		endpoint = "ingress"
	} else if e.endpoint == copyPublisher {
		endpoint = "publisher"
	}
	if operation == "" || endpoint == "" {
		return "unknown", "", ""
	}
	if e.operation == copyAbortClose {
		return operation, endpoint, "not_applicable"
	}
	toPublisher := e.operation == copyRead && e.endpoint == copyIngress ||
		e.operation != copyRead && e.endpoint == copyPublisher
	if toPublisher {
		direction = "visitor_to_publisher"
	} else {
		direction = "publisher_to_visitor"
	}
	return
}

type copyHalfCloser interface{ CloseWrite() error }
type copyReadCloser interface{ CloseRead() error }
type copyResetter interface{ Reset(uint32) error }

// only the references passed to Copy are adapted. its abort closes are therefore
// distinct from the owner's deferred closes of the original objects. unknown
// method sets, including future ReaderFrom/WriterTo paths, keep both originals.
func (e *ForwardingError) copyStreams(ctx context.Context, ingress, publisher net.Conn, stopped string, observer ForwardingObserver) error {
	e.phase, e.step = "copy", "copy"
	left, right, observed := copyDiagnosticArguments(ingress, publisher)
	e.copyMethodsObserved = observed
	var leftDoneFirst bool
	var upload, download func(int64)
	if observer != nil {
		upload, download = observer.RelayByteObservers()
	}
	copied, err := streamcopy.CopyWithProgress(left, right, upload, download, func(left bool) { leftDoneFirst = left })
	e.copyResult = err
	e.sent, e.returned = copied.LeftToRight, copied.RightToLeft
	switch {
	case ctx.Err() != nil:
		e.closeTrigger = stopped
	case leftDoneFirst:
		e.closeTrigger = "ingress_to_publisher_copy_ended"
	default:
		e.closeTrigger = "publisher_to_ingress_copy_ended"
	}
	return err
}

func copyDiagnosticArguments(left, right net.Conn) (net.Conn, net.Conn, bool) {
	observedLeft, leftOK := copyDiagnosticArgument(left, copyIngress)
	observedRight, rightOK := copyDiagnosticArgument(right, copyPublisher)
	if !leftOK || !rightOK {
		return left, right, false
	}
	return observedLeft, observedRight, true
}

func copyDiagnosticArgument(connection net.Conn, endpoint copyEndpoint) (net.Conn, bool) {
	return streamcopy.DiagnosticArgument(connection, func(operation streamcopy.Operation, cause error) error {
		return &copyOperationError{operation: operation, endpoint: endpoint, cause: cause}
	})
}
