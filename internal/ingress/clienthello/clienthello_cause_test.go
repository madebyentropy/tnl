package clienthello

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestInspectClientHelloPreservesReadCause(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code ClientHelloErrorCode
	}{
		{"reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, ErrorMalformedClientHello},
		{"EOF", io.EOF, ErrorIncompleteClientHello},
		{"unexpected EOF", io.ErrUnexpectedEOF, ErrorIncompleteClientHello},
		{"timeout", &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}, ErrorClientHelloTimeout},
		{"closed", net.ErrClosed, ErrorMalformedClientHello},
		{"other", errors.New("private native cause"), ErrorMalformedClientHello},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, prefix := range [][]byte{nil, {22, 3}, {22, 3, 3, 0, 40}, {22, 3, 3, 0, 40, 1}} {
				connection := &readFailureConn{
					Reader: io.MultiReader(bytes.NewReader(prefix), failingReader{test.err}),
				}
				_, err := InspectClientHello(connection)
				cause := test.err
				// io.ReadFull distinguishes EOF after a partial header or payload.
				if cause == io.EOF && (len(prefix) == 2 || len(prefix) == 6) {
					cause = io.ErrUnexpectedEOF
				}
				assertInspectionCause(t, err, cause, test.code)
				if len(connection.deadlines) != 2 || connection.deadlines[0].IsZero() || !connection.deadlines[1].IsZero() {
					t.Fatal("inspection did not set and clear its existing read deadline")
				}
				if _, ok := test.err.(*net.OpError); ok {
					var network *net.OpError
					if !errors.As(err, &network) || network != test.err {
						t.Fatal("native network error is not available through errors.As")
					}
				}
			}
		})
	}
}

func TestInspectClientHelloPreservesDeadlineSetupCause(t *testing.T) {
	cause := errors.New("private deadline setup cause")
	connection := &readFailureConn{Reader: bytes.NewReader(nil), deadlineError: cause}
	_, err := InspectClientHello(connection)
	assertInspectionCause(t, err, cause, ErrorMalformedClientHello)
	if connection.reads != 0 {
		t.Fatal("inspection read after deadline setup failed")
	}
}

func TestMalformedClientHelloHasNoNativeReadCause(t *testing.T) {
	_, err := inspectClientHello(bytes.NewReader(tlsRecords([]byte{2, 0, 0, 0})))
	var inspection *ClientHelloError
	if !errors.As(err, &inspection) || inspection.Code != ErrorMalformedClientHello || errors.Unwrap(err) != nil {
		t.Fatal("malformed TLS must remain distinct from an underlying read failure")
	}
}

func assertInspectionCause(t *testing.T, err, cause error, code ClientHelloErrorCode) {
	t.Helper()
	var inspection *ClientHelloError
	if !errors.As(err, &inspection) || inspection.Code != code {
		t.Fatalf("inspection code changed: got %v, want %s", err, code)
	}
	if !errors.Is(err, cause) {
		t.Fatal("inspection discarded its native cause")
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
		if fmt.Sprintf(format, err) != string(code) {
			t.Fatalf("%s formatting exposed more than the stable inspection code", format)
		}
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

type readFailureConn struct {
	io.Reader
	deadlineError error
	deadlines     []time.Time
	reads         int
}

func (c *readFailureConn) Read(p []byte) (int, error) {
	c.reads++
	return c.Reader.Read(p)
}

func (*readFailureConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (*readFailureConn) Close() error                     { return nil }
func (*readFailureConn) LocalAddr() net.Addr              { return nil }
func (*readFailureConn) RemoteAddr() net.Addr             { return nil }
func (*readFailureConn) SetDeadline(time.Time) error      { return nil }
func (*readFailureConn) SetWriteDeadline(time.Time) error { return nil }
func (c *readFailureConn) SetReadDeadline(deadline time.Time) error {
	c.deadlines = append(c.deadlines, deadline)
	return c.deadlineError
}
