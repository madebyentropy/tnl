//go:build !js

package muxsession

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type failedWebSocketWrite struct {
	net.Conn
	fail    atomic.Bool
	readEOF atomic.Bool
}

func (c *failedWebSocketWrite) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && c.readEOF.Load() {
		return n, io.EOF
	}
	return n, err
}

func (c *failedWebSocketWrite) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
	}
	return c.Conn.Write(p)
}

func TestWebSocketTerminalStreamCloseKeepsOperationFailure(t *testing.T) {
	for _, failure := range []string{"read EOF", "write broken pipe"} {
		t.Run(failure, func(t *testing.T) {
			listener, serverTLS, clientTLS := webSocketTestListener(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type accepted struct {
				session Session
				socket  *failedWebSocketWrite
				err     error
			}
			results := make(chan accepted, 1)
			go func() {
				raw, err := listener.Accept()
				if err != nil {
					results <- accepted{err: err}
					return
				}
				socket := &failedWebSocketWrite{Conn: raw}
				session, err := AcceptWebSocket(ctx, socket, serverTLS, WebSocketConfig{})
				results <- accepted{session, socket, err}
			}()
			client, err := (WebSocketConnector{TLSConfig: clientTLS, Config: WebSocketConfig{DisableProxy: true}}).Connect(ctx,
				Endpoint{Address: listener.Addr().String(), ServerName: "relay.test"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server := <-results
			if server.err != nil {
				t.Fatal(server.err)
			}
			defer server.session.Close()
			stream, err := server.session.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.AcceptStream(ctx); err != nil {
				t.Fatal(err)
			}
			want := error(io.EOF)
			if failure == "read EOF" {
				// TCP can report a reset when unread yamux control frames remain.
				// inject EOF at the socket to exercise the reported WSS reader path.
				server.socket.readEOF.Store(true)
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				want = syscall.EPIPE
				server.socket.fail.Store(true)
				_, _ = stream.Write([]byte("trigger failed websocket flush"))
			}
			select {
			case <-server.session.Done():
			case <-ctx.Done():
				t.Fatal("websocket failure did not terminate session")
			}
			if err := server.session.Close(); err != nil {
				t.Fatal("socket cleanup failed", err)
			}
			if err := server.session.Err(); !errors.Is(err, want) {
				t.Fatal("session lost operation failure", err)
			}
			if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, want) {
				t.Fatal("stream read lost operation failure", err)
			}
			if err := stream.CloseWrite(); !errors.Is(err, want) {
				t.Fatal("half-close hid failed delivery", err)
			}
			if err := stream.Close(); err != nil {
				t.Fatal("joined stream close reported session termination as cleanup", err)
			}
		})
	}
}
