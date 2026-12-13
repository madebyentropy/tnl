package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type publicUpgradeVisitor struct {
	connection *tls.Conn
	reader     *bufio.Reader
}

// dial selects ingress; trust verifies the service hostname at the publisher.
func openPublicUpgrade(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), trust *tls.Config, hostname, path string) (publicUpgradeVisitor, error) {
	raw, err := dial(ctx, "tcp", net.JoinHostPort(hostname, "443"))
	if err != nil {
		return publicUpgradeVisitor{}, err
	}
	config := trust.Clone()
	config.ServerName, config.MinVersion = hostname, tls.VersionTLS13
	connection := tls.Client(raw, config)
	visitor := publicUpgradeVisitor{connection, bufio.NewReader(connection)}
	deadline := time.Now().Add(15 * time.Second)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	_ = connection.SetDeadline(deadline)
	_, err = fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", path, hostname)
	if err == nil {
		var response *http.Response
		response, err = http.ReadResponse(visitor.reader, nil)
		if err == nil && response.StatusCode != http.StatusSwitchingProtocols {
			body, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
			_ = response.Body.Close()
			err = fmt.Errorf("public upgrade: status %d code=%s body=%q", response.StatusCode, response.Header.Get("Tnl-Error-Code"), body)
		}
	}
	if err == nil {
		state := connection.ConnectionState()
		if !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
			err = errors.New("public upgrade did not use verified visitor TLS")
		}
	}
	if err != nil {
		_ = connection.Close()
		return publicUpgradeVisitor{}, err
	}
	_ = connection.SetDeadline(time.Time{})
	return visitor, nil
}

func (v publicUpgradeVisitor) echo(message string) error {
	_ = v.connection.SetDeadline(time.Now().Add(10 * time.Second))
	defer v.connection.SetDeadline(time.Time{})
	if _, err := io.WriteString(v.connection, message); err != nil {
		return fmt.Errorf("retained upgrade write: %w", err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(v.reader, got); err != nil {
		return fmt.Errorf("retained upgrade response: %w", err)
	}
	if string(got) != message {
		return fmt.Errorf("retained upgrade response: got %q want %q", got, message)
	}
	return nil
}

type publicUpgradeClosure struct {
	index int
	at    time.Time
}

// each request uses a unique numeric path. retaining every closure as an event
// permits arbitrary visitor counts without blocking target cleanup on a channel.
type publicUpgradeTarget struct {
	server   *httptest.Server
	mu       sync.Mutex
	sockets  map[int]net.Conn
	seen     map[int]bool
	closed   eventRecorder[publicUpgradeClosure]
	work     sync.WaitGroup
	requests atomic.Int32
	messages atomic.Int32
	active   atomic.Int32
}

func newPublicUpgradeTarget(t *testing.T) *publicUpgradeTarget {
	t.Helper()
	target := &publicUpgradeTarget{sockets: make(map[int]net.Conn), seen: make(map[int]bool)}
	target.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target.requests.Add(1)
		index, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			t.Error("unexpected upgrade target request", r.URL.Path)
			return
		}
		target.work.Add(1)
		defer target.work.Done()
		conn, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("hijack upgrade target", err)
			return
		}
		target.mu.Lock()
		if target.seen[index] {
			target.mu.Unlock()
			_ = conn.Close()
			t.Error("visitor request replayed at target", index)
			return
		}
		target.sockets[index], target.seen[index] = conn, true
		target.mu.Unlock()
		target.active.Add(1)
		defer func() {
			_ = conn.Close()
			target.mu.Lock()
			delete(target.sockets, index)
			target.mu.Unlock()
			target.active.Add(-1)
			target.closed.append(publicUpgradeClosure{index, time.Now()})
		}()
		if _, err := io.WriteString(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil || buffer.Flush() != nil {
			return
		}
		for {
			message, err := buffer.ReadString('\n')
			if err != nil {
				return
			}
			target.messages.Add(1)
			if _, err := io.WriteString(conn, message); err != nil {
				return
			}
		}
	}))
	t.Cleanup(func() {
		target.server.Close()
		target.mu.Lock()
		for _, conn := range target.sockets {
			_ = conn.Close()
		}
		target.mu.Unlock()
		target.work.Wait()
	})
	return target
}

func (target *publicUpgradeTarget) address() string {
	return strings.TrimPrefix(target.server.URL, "http://")
}

func (target *publicUpgradeTarget) requireOpen(t *testing.T) {
	t.Helper()
	if closed, _ := target.closed.snapshot(); len(closed) != 0 {
		t.Fatalf("target %d closed before authority changed at %s", closed[0].index, closed[0].at)
	}
}

func (target *publicUpgradeTarget) requireOpenUntil(t *testing.T, until time.Time) {
	t.Helper()
	ctx, cancel := context.WithDeadline(t.Context(), until)
	defer cancel()
	cursor := 0
	closure, err := target.closed.next(ctx, &cursor)
	if err == nil {
		t.Fatalf("target %d closed %s before its authority deadline", closure.index, until.Sub(closure.at))
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("wait for target authority deadline", err)
	}
}

func (target *publicUpgradeTarget) requireClosed(t *testing.T, count int, until, earliest time.Time) {
	t.Helper()
	ctx, cancel := context.WithDeadline(t.Context(), until)
	defer cancel()
	seen := make(map[int]bool)
	cursor := 0
	for len(seen) < count {
		closure, err := target.closed.next(ctx, &cursor)
		if err != nil {
			t.Fatal("target sockets did not close", seen, err)
		}
		if closure.at.Before(earliest) || seen[closure.index] {
			t.Fatal("target closed early or duplicate closure", closure)
		}
		seen[closure.index] = true
	}
}
