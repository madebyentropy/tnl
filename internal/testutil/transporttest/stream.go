package transporttest

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// RunSimulated gives each subtest its own clock, including fixture cleanup.
func RunSimulated(t *testing.T, name string, scenario func(*testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) { synctest.Test(t, scenario) })
}

// Listener pairs dials and accepts within one synctest bubble. each test
// chooses its own loopback ports, independent of the host's port inventory.
type Listener struct {
	addr     *net.TCPAddr
	incoming chan net.Conn
	done     chan struct{}
	once     sync.Once
}

func Listen(port int) *Listener {
	return &Listener{
		addr:     &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
		incoming: make(chan net.Conn), done: make(chan struct{}),
	}
}

func (l *Listener) Addr() net.Addr { return l.addr }

func (l *Listener) Closed() <-chan struct{} { return l.done }

// Listeners routes a dial by address when both relay slots are in memory.
type Listeners []*Listener

func (ls Listeners) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	for _, l := range ls {
		if l.addr.String() == address {
			return l.DialContext(ctx, network, address)
		}
	}
	return nil, &net.AddrError{Err: "unknown fixture address", Addr: address}
}

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c := <-l.incoming:
		return c, nil
	}
}

func (l *Listener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if (network != "tcp" && network != "tcp4") || address != l.addr.String() {
		return nil, &net.AddrError{Err: "unknown fixture address", Addr: address}
	}
	// independent pipes let streamcopy send EOF without interrupting
	// the response traveling in the opposite direction.
	clientRead, serverWrite := net.Pipe()
	serverRead, clientWrite := net.Pipe()
	client := socket{clientRead, clientWrite}
	server := socket{serverRead, serverWrite}
	select {
	case l.incoming <- server:
		return client, nil
	case <-l.done:
	case <-ctx.Done():
	}
	_ = client.Close()
	_ = server.Close()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return nil, net.ErrClosed
}

type socket struct {
	net.Conn
	writer net.Conn
}

func (s socket) CloseWrite() error                  { return s.writer.Close() }
func (s socket) Close() error                       { return errors.Join(s.Conn.Close(), s.CloseWrite()) }
func (s socket) SetWriteDeadline(t time.Time) error { return s.writer.SetWriteDeadline(t) }
func (s socket) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

func (s socket) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, net.ErrClosed
	}
	return n, err
}

func (s socket) Write(p []byte) (int, error) {
	// TCP reports net.ErrClosed when TLS sends close_notify after the
	// transport has already closed its socket. net.Pipe uses io.ErrClosedPipe.
	n, err := s.writer.Write(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, net.ErrClosed
	}
	return n, err
}
