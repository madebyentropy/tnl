package ingress

import (
	"net"

	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
)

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
