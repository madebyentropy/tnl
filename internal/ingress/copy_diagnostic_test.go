package ingress

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	quic "github.com/quic-go/quic-go"
)

type diagnosticTestConn struct {
	net.Conn
	read, write, half, close error
}

func TestIngressUploadStopRequiresCleanResponseAndCleanup(t *testing.T) {
	stop := &quic.StreamError{Remote: true}
	write := &copyOperationError{operation: streamcopy.Write, cause: stop}
	if !uploadStoppedAfterResponse(false, 1, errors.Join(nil, write, nil)) {
		t.Fatal("lost post-response upload stop")
	}
	if uploadStoppedAfterResponse(true, 1, errors.Join(write)) || uploadStoppedAfterResponse(false, 0, errors.Join(write)) {
		t.Fatal("assumed a response before delivery")
	}
	for _, err := range []error{
		errors.Join(write, net.ErrClosed),
		errors.Join(&copyOperationError{operation: streamcopy.Write, cause: errors.Join(stop, io.ErrShortWrite)}),
		errors.Join(&copyOperationError{operation: streamcopy.Write, cause: &quic.StreamError{}}),
		errors.Join(&copyOperationError{operation: streamcopy.Write, cause: &quic.StreamError{Remote: true, ErrorCode: 1}}),
		errors.Join(&copyOperationError{operation: streamcopy.Write, visitor: true, cause: stop}),
		errors.Join(&copyOperationError{operation: streamcopy.HalfClose, cause: stop}),
	} {
		if uploadStoppedAfterResponse(false, 1, err) {
			t.Fatal("misclassified independent copy failure", err)
		}
	}
}

func (c *diagnosticTestConn) Read(p []byte) (int, error)  { return copy(p, "body"), c.read }
func (c *diagnosticTestConn) Write(p []byte) (int, error) { return len(p), c.write }
func (c *diagnosticTestConn) CloseWrite() error           { return c.half }
func (c *diagnosticTestConn) Close() error                { return c.close }

func TestIngressCopyRetainsReturningMethodAndPrivateCause(t *testing.T) {
	for _, visitor := range []bool{false, true} {
		for _, operation := range []streamcopy.Operation{streamcopy.Read, streamcopy.Write, streamcopy.HalfClose, streamcopy.AbortClose} {
			t.Run(fmt.Sprintf("visitor=%t/%s", visitor, operation), func(t *testing.T) {
				cause := &net.OpError{Op: "secret operation", Err: syscall.ECONNRESET}
				connection := &diagnosticTestConn{read: cause, write: cause, half: cause, close: cause}
				left, right, observed := copyDiagnosticArguments(connection, connection)
				if !observed {
					t.Fatal("known method sets were not observed")
				}
				chosen := right
				if visitor {
					chosen = left
				}
				var err error
				switch operation {
				case streamcopy.Read:
					_, err = chosen.Read(make([]byte, 8))
				case streamcopy.Write:
					_, err = chosen.Write([]byte("body"))
				case streamcopy.HalfClose:
					err = chosen.(interface{ CloseWrite() error }).CloseWrite()
				case streamcopy.AbortClose:
					err = chosen.Close()
				}
				var marked *copyOperationError
				if !errors.As(err, &marked) || marked.Unwrap() != cause || !errors.Is(err, syscall.ECONNRESET) || marked.Code() != "ingress.copy_operation_failed" {
					t.Fatal("returning call lost cause identity or classification")
				}
				op, endpoint, direction := marked.ForwardingCopyOperation()
				expectedEndpoint := "relay"
				if visitor {
					expectedEndpoint = "visitor"
				}
				expectedDirection := "publisher_to_visitor"
				if visitor && operation == streamcopy.Read || !visitor && operation != streamcopy.Read {
					expectedDirection = "visitor_to_publisher"
				}
				if operation == streamcopy.AbortClose {
					expectedDirection = "not_applicable"
				}
				if op != operation.String() || endpoint != expectedEndpoint || direction != expectedDirection {
					t.Fatal("returning call lost its owner", op, endpoint, direction)
				}
				if strings.Contains(fmt.Sprintf("%v %#v", err, err), "secret") {
					t.Fatal("copy diagnostics rendered private error text")
				}
			})
		}
	}
}

func TestIngressCopyKeepsExactEOFSentinelAndUnsupportedHalfClose(t *testing.T) {
	connection := &diagnosticTestConn{read: io.EOF, write: io.EOF, half: errors.ErrUnsupported}
	left, _, observed := copyDiagnosticArguments(connection, connection)
	if !observed {
		t.Fatal("missing observation")
	}
	if _, err := left.Read(make([]byte, 8)); err != io.EOF {
		t.Fatal("read EOF was wrapped")
	}
	if _, err := left.Write([]byte("body")); err == io.EOF || !errors.Is(err, io.EOF) {
		t.Fatal("write EOF lost its operation")
	}
	if err := left.(interface{ CloseWrite() error }).CloseWrite(); err != errors.ErrUnsupported {
		t.Fatal("unsupported capability changed")
	}
}
