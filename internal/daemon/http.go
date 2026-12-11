package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/httpclient"
)

// matchedAPIPattern also probes known HTTP methods when the router reports a
// method mismatch, so the owning API still handles authentication and fallback.
func matchedAPIPattern(request *http.Request, match func(*http.Request) string) string {
	if pattern := match(request); pattern != "" && pattern != "/" {
		return pattern
	}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if method == request.Method {
			continue
		}
		candidate := *request
		candidate.Method = method
		if pattern := match(&candidate); pattern != "" && pattern != "/" {
			return pattern
		}
	}
	return ""
}

func controlHTTPServer(handler http.Handler, tlsConfig *tls.Config) *http.Server {
	pending := &controlHTTPPending{connections: make(map[net.Conn]struct{})}
	server := &http.Server{
		Handler: handler, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 3 * time.Minute,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog:  log.New(io.Discard, "", 0),
		ConnState: pending.observe,
	}
	server.RegisterOnShutdown(pending.close)
	return server
}

// net/http keeps new connections non-idle for five seconds during Shutdown.
// unused sockets and unfinished tls handshakes have no request to drain.
type controlHTTPPending struct {
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	stopped     bool
}

func (p *controlHTTPPending) observe(conn net.Conn, state http.ConnState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if state != http.StateNew {
		delete(p.connections, conn)
	} else if p.stopped {
		_ = closeHTTPConnection(conn)
	} else {
		p.connections[conn] = struct{}{}
	}
}

func (p *controlHTTPPending) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	// close under the state lock so a pending connection cannot enter its
	// request handler between selection and closure.
	for conn := range p.connections {
		_ = closeHTTPConnection(conn)
		delete(p.connections, conn)
	}
}

func closeHTTPConnection(conn net.Conn) error {
	if secure, ok := conn.(*tls.Conn); ok {
		// no application request needs a graceful tls close notification,
		// which can itself block waiting for a peer that never reads.
		conn = secure.NetConn()
	}
	return closeNetworkListener(conn)
}

func serveTLS(server *http.Server, listener net.Listener) error {
	err := server.ServeTLS(listener, "", "")
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func newPrivateHTTPClient(base *http.Client, dialAddress string) (*http.Client, error) {
	if base == nil {
		return nil, errors.New("service HTTP client is required")
	}
	baseTransport := base.Transport
	if baseTransport == nil {
		baseTransport = http.DefaultTransport
	}
	if dialAddress != "" {
		configured, ok := baseTransport.(*http.Transport)
		if !ok {
			return nil, errors.New("service dial override requires an HTTP transport")
		}
		transport := configured.Clone()
		dialer := new(net.Dialer)
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, dialAddress)
		}
		baseTransport = transport
	}
	client := *base
	client.Transport = baseTransport
	client.Timeout = 30 * time.Second
	return httpclient.PostQuantum(&client)
}
