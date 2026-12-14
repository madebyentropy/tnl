package ingress

import (
	"net"

	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	quic "github.com/quic-go/quic-go"
)

// a completed response copy followed by a remote zero-code stop on upload
// is distinct from a broken response. encrypted bytes cannot tell us whether
// the visitor was sending a TLS shutdown alert or another request.
func uploadStoppedAfterResponse(uploadFirst bool, responseBytes int64, err error) bool {
	if uploadFirst || responseBytes == 0 {
		return false
	}
	// CopyWithProgress joins the two copies and any abort cleanup. only
	// a single failed write leaves the opposite direction and cleanup clean.
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != 1 {
		return false
	}
	op, ok := joined.Unwrap()[0].(*copyOperationError)
	if !ok || op.visitor || op.operation != streamcopy.Write {
		return false
	}
	stop, ok := op.cause.(*quic.StreamError)
	return ok && stop.Remote && stop.ErrorCode == 0
}

// copyOperationError retains the exact returning interface call. neither its
// direction nor a native reset code identifies which peer initiated closure.
type copyOperationError struct {
	operation streamcopy.Operation
	visitor   bool
	cause     error
}

func (*copyOperationError) Error() string      { return "visitor copy operation failed" }
func (*copyOperationError) Code() string       { return "ingress.copy_operation_failed" }
func (e *copyOperationError) GoString() string { return e.Error() }
func (e *copyOperationError) Unwrap() error    { return e.cause }

func (e *copyOperationError) ForwardingCopyOperation() (operation, endpoint, direction string) {
	operation = e.operation.String()
	endpoint = "relay"
	if e.visitor {
		endpoint = "visitor"
	}
	direction = "not_applicable"
	if e.operation != streamcopy.AbortClose {
		direction = "publisher_to_visitor"
		if e.visitor && e.operation == streamcopy.Read || !e.visitor && e.operation != streamcopy.Read {
			direction = "visitor_to_publisher"
		}
	}
	return
}

func copyDiagnosticArguments(visitor, relay net.Conn) (net.Conn, net.Conn, bool) {
	adapt := func(connection net.Conn, visitor bool) (net.Conn, bool) {
		return streamcopy.DiagnosticArgument(connection, func(operation streamcopy.Operation, cause error) error {
			return &copyOperationError{operation: operation, visitor: visitor, cause: cause}
		})
	}
	left, leftOK := adapt(visitor, true)
	right, rightOK := adapt(relay, false)
	if !leftOK || !rightOK {
		return visitor, relay, false
	}
	return left, right, true
}
