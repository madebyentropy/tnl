package muxsession

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
)

type endedYamuxRead struct {
	net.Conn
	end atomic.Bool
}

func (c *endedYamuxRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.end.Load() {
		return n, io.EOF
	}
	return n, err
}

func TestYamuxTerminalStreamCloseJoinsPhysicalCleanup(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed_close=%t", failed), func(t *testing.T) {
			local, remote := net.Pipe()
			reader := &endedYamuxRead{Conn: local}
			socket := &gatedYamuxSocketClose{Conn: reader, started: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(socket.release) })
			physical := errors.New("independent physical cleanup")
			if failed {
				socket.err = physical
			}
			client, err := newYamuxSession(socket, true, 4)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { release(); _ = client.Close() }()
			server, err := newYamuxSession(remote, false, 4)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			stream, err := client.OpenStream(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := server.AcceptStream(t.Context()); err != nil {
				t.Fatal(err)
			}
			lifetime, err := client.OpenStream(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := server.AcceptStream(t.Context()); err != nil {
				t.Fatal(err)
			}
			// fail only the reader while the peer still drains writes. this
			// makes yamux publish shutdown before entering gated socket close.
			reader.end.Store(true)
			if err := reader.SetReadDeadline(time.Now()); err != nil {
				t.Fatal(err)
			}
			<-socket.started
			<-client.Done()
			closed := make(chan error, 1)
			go func() { closed <- stream.Close() }()
			select {
			case err := <-closed:
				t.Fatal("stream cleanup returned before the socket joined", err)
			case <-time.After(20 * time.Millisecond):
			}
			release()
			err = <-closed
			if failed {
				if !errors.Is(err, physical) {
					t.Fatal("stream cleanup lost physical failure", err)
				}
			} else if err != nil {
				t.Fatal("session termination reported as cleanup failure", err)
			}
			if reason := client.Err(); !errors.Is(reason, io.EOF) && !errors.Is(reason, io.ErrClosedPipe) {
				t.Fatal("cleanup changed the session's operation failure", reason)
			}
			_, writeErr := lifetime.Write([]byte("end"))
			finErr := lifetime.CloseWrite()
			end := errors.Join(writeErr, finErr)
			if !SessionCloseCauseOnly(client, end) || SessionCloseCauseOnly(client, errors.Join(end, physical)) {
				t.Fatal("failed end frame and FIN lost their exact session cause", end)
			}
			if err := lifetime.Close(); errors.Is(err, physical) != failed {
				t.Fatal("lifetime cleanup changed the physical result", err)
			}
		})
	}
}

func TestYamuxTerminalCloseRequiresExactCauseAndKeepsJoinedFailures(t *testing.T) {
	terminal := fmt.Errorf("failed websocket read: %w", io.EOF)
	reset := fmt.Errorf("%w: connection closed: %w", yamux.ErrStreamReset, terminal)
	for _, propagated := range []error{terminal, reset, fmt.Errorf("stream close: %w", reset), errors.Join(reset, terminal)} {
		if !yamuxTerminalCloseOnly(propagated, terminal) {
			t.Fatal("lost exact terminal cause", propagated)
		}
		for _, independent := range []error{
			io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe, net.ErrClosed,
			errors.New(terminal.Error()), errors.New("socket close failed"),
			&yamux.StreamError{Remote: true, ErrorCode: 71},
			&yamux.StreamError{ErrorCode: 71},
			normalCloseTimeout{terminal}, normalCloseOpaque{},
		} {
			for _, joined := range []error{
				errors.Join(propagated, independent), errors.Join(independent, propagated),
				normalCloseWrapped{normalCloseJoined{propagated, independent}},
			} {
				if yamuxTerminalCloseOnly(joined, terminal) {
					t.Fatal("terminal cause hid independent cleanup", joined)
				}
			}
		}
	}
}

func TestYamuxStreamResetKeepsSelectedWriterFailure(t *testing.T) {
	read := fmt.Errorf("reader: %w", net.ErrClosed)
	write := errors.New("writer failed")
	c := &yamuxNetwork{readErr: read, writeErr: write}
	reset := fmt.Errorf("%w: connection closed: %w", yamux.ErrStreamReset, read)
	got := c.resetCause(reset, write)
	if !errors.Is(got, write) || !errors.Is(got, yamux.ErrStreamReset) || !yamuxTerminalCloseOnly(got, write) {
		t.Fatal("stream lost the session's write failure", got)
	}
	for _, other := range []error{
		fmt.Errorf("%w: connection closed: %w", yamux.ErrStreamReset, fmt.Errorf("reader: %w", net.ErrClosed)),
		&yamux.StreamError{Remote: true, ErrorCode: 7},
		errors.Join(reset, io.ErrUnexpectedEOF),
	} {
		if c.resetCause(other, write) != other {
			t.Fatal("session failure displaced an independent error", other)
		}
	}
	if c.resetCause(reset, errors.New(write.Error())) != reset {
		t.Fatal("unrelated terminal cause replaced the reset")
	}
}

func TestYamuxStreamCleanupRequiresAnExactOwnedTerminalCause(t *testing.T) {
	read := fmt.Errorf("owned reader: %w", io.EOF)
	write := fmt.Errorf("owned writer: %w", io.ErrClosedPipe)
	session := &yamuxSession{owned: &yamuxNetwork{readErr: read, writeErr: write}}
	for _, cause := range []error{read, write, yamux.ErrSessionShutdown} {
		reset := fmt.Errorf("%w: connection closed: %w", yamux.ErrStreamReset, cause)
		for _, propagated := range []error{cause, reset, fmt.Errorf("stream: %w", reset)} {
			if !session.streamCloseCauseOnly(propagated, write) {
				t.Fatal("stream cleanup lost an exact owned terminal cause", propagated)
			}
			for _, independent := range []error{
				io.EOF, io.ErrClosedPipe, net.ErrClosed, errors.New(cause.Error()),
				errors.New("independent cleanup"), &yamux.StreamError{Remote: true, ErrorCode: 71},
				normalCloseTimeout{cause},
			} {
				if session.streamCloseCauseOnly(errors.Join(propagated, independent), write) {
					t.Fatal("an owned I/O cause hid independent stream cleanup", independent)
				}
			}
		}
	}
}

func TestYamuxCloseNormalizationKeepsIndependentFailures(t *testing.T) {
	for _, terminal := range []error{yamux.ErrSessionShutdown, yamux.ErrRemoteGoAway, yamux.ErrStreamClosed, net.ErrClosed} {
		if normalizeYamuxError(terminal) != ErrClosed {
			t.Fatal("normal closure lost classification", terminal)
		}
		for _, independent := range []error{
			errStreamCleanupBlocked, io.EOF, errors.New("physical close failed"),
			&yamux.StreamError{Remote: true, ErrorCode: 71},
			normalCloseTimeout{terminal},
		} {
			joined := errors.Join(terminal, independent)
			if got := normalizeYamuxError(joined); got != joined {
				t.Fatal("normalizing close discarded an independent failure", joined, got)
			}
		}
	}
}

func TestYamuxStreamClosePreservesIndependentReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		client, err := newYamuxSession(left, true, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := newYamuxSession(right, false, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		stream, err := client.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		remote, err := server.AcceptStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Reset(71); err != nil {
			t.Fatal(err)
		}
		_, reset := stream.Read(make([]byte, 1))
		if reset == nil {
			t.Fatal("missing remote reset")
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); !errors.Is(err, reset) {
			t.Fatal("session termination hid an independent stream reset", err)
		}
	})
}
