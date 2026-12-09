package streamcopy

import (
	"errors"
	"io"
	"net"
	"reflect"
)

// Operation names the returning copy-interface call, not an inferred syscall.
type Operation uint8

const (
	Read Operation = iota + 1
	Write
	HalfClose
	AbortClose
)

func (o Operation) String() string {
	switch o {
	case Read:
		return "read"
	case Write:
		return "write"
	case HalfClose:
		return "half_close"
	case AbortClose:
		return "copy_abort_close"
	default:
		return "unknown"
	}
}

// DiagnosticArgument adapts only copy's borrowed argument. the owner supplies
// its typed error wrapper. unknown method sets keep the original connection,
// including ReaderFrom/WriterTo fast paths and future transport capabilities.
func DiagnosticArgument(connection net.Conn, mark func(Operation, error) error) (net.Conn, bool) {
	if connection == nil || mark == nil {
		return connection, false
	}
	half, hasHalf := connection.(interface{ CloseWrite() error })
	read, hasRead := connection.(interface{ CloseRead() error })
	reset, hasReset := connection.(interface{ Reset(uint32) error })
	methods := reflect.TypeOf(connection)
	for i := range methods.NumMethod() {
		switch methods.Method(i).Name {
		case "Read", "Write", "Close", "LocalAddr", "RemoteAddr", "SetDeadline", "SetReadDeadline", "SetWriteDeadline":
		case "CloseWrite":
			if !hasHalf {
				return connection, false
			}
		case "CloseRead":
			if !hasRead {
				return connection, false
			}
		case "Reset":
			if !hasReset {
				return connection, false
			}
		default:
			return connection, false
		}
	}
	if !hasHalf && (hasRead || hasReset) || hasRead && hasReset {
		return connection, false
	}
	base := &diagnosticConn{Conn: connection, mark: mark}
	if !hasHalf {
		return base, true
	}
	closed := &diagnosticHalfConn{diagnosticConn: base, half: half}
	if hasRead {
		return &diagnosticReadHalfConn{diagnosticHalfConn: closed, read: read}, true
	}
	if hasReset {
		return &diagnosticResetHalfConn{diagnosticHalfConn: closed, reset: reset}, true
	}
	return closed, true
}

type diagnosticConn struct {
	net.Conn
	mark func(Operation, error) error
}

func (c *diagnosticConn) result(operation Operation, err error) error {
	if err == nil {
		return nil
	}
	return c.mark(operation, err)
}

func (c *diagnosticConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// only the exact read sentinel is consumed by io.Copy. joined EOF and
	// EOF returned by Write remain failures with their original causes.
	if err == io.EOF {
		return n, err
	}
	return n, c.result(Read, err)
}

func (c *diagnosticConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, c.result(Write, err)
}

func (c *diagnosticConn) Close() error { return c.result(AbortClose, c.Conn.Close()) }

type diagnosticHalfConn struct {
	*diagnosticConn
	half interface{ CloseWrite() error }
}

func (c *diagnosticHalfConn) CloseWrite() error {
	err := c.half.CloseWrite()
	if err == errors.ErrUnsupported {
		return err
	}
	return c.result(HalfClose, err)
}

type diagnosticReadHalfConn struct {
	*diagnosticHalfConn
	read interface{ CloseRead() error }
}

func (c *diagnosticReadHalfConn) CloseRead() error { return c.read.CloseRead() }

type diagnosticResetHalfConn struct {
	*diagnosticHalfConn
	reset interface{ Reset(uint32) error }
}

func (c *diagnosticResetHalfConn) Reset(code uint32) error { return c.reset.Reset(code) }
