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

	controlclient "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func checkIngressPeerRevokedPublisherExit(t *testing.T, revoked bool, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var problem *controlclient.ProblemError
	if !revoked || !errors.As(err, &problem) || problem.Status != http.StatusNotFound ||
		problem.Problem.Code != controlv1.NotFound || !failure.OnlyAny(err, controlclient.ErrNotFound, problem) {
		t.Errorf("revoked publisher shutdown: %v", err)
	}
}

// retain control's first signed authority verbatim. current relay observations
// still arrive, but neither a refresh nor direct renewal may extend this grant.
type ingressPeerPinnedAuthority struct {
	mu    sync.Mutex
	state *ingress.ServicePeerState
}

func (a *ingressPeerPinnedAuthority) configure(config *ingress.ForwarderConfig) {
	source := config.PeerState
	config.PeerState = func(ctx context.Context, run, ingressRun string) (ingress.ServicePeerState, error) {
		state, err := source(ctx, run, ingressRun)
		if err != nil {
			return state, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.state == nil {
			first := state
			a.state = &first
		}
		state.Authority, state.Key, state.Until = a.state.Authority, a.state.Key, a.state.Until
		return state, nil
	}
}

func (a *ingressPeerPinnedAuthority) deadline(t *testing.T) time.Time {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		t.Fatal("publisher never received signed ingress authority")
	}
	until := time.Unix(a.state.Authority.ValidUntil, 0)
	if a.state.Until.Before(until) {
		until = a.state.Until
	}
	return until
}

type ingressPeerTargetClosure struct {
	index int
	at    time.Time
}

type ingressPeerOutageTarget struct {
	server   *httptest.Server
	mu       sync.Mutex
	sockets  map[int]net.Conn
	closed   chan ingressPeerTargetClosure
	work     sync.WaitGroup
	requests atomic.Int32
	messages atomic.Int32
}

func newIngressPeerOutageTarget(t *testing.T) *ingressPeerOutageTarget {
	t.Helper()
	target := &ingressPeerOutageTarget{sockets: make(map[int]net.Conn), closed: make(chan ingressPeerTargetClosure, 8)}
	target.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target.requests.Add(1)
		index, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			t.Error("unexpected target request", r.URL.Path)
			return
		}
		target.work.Add(1)
		defer target.work.Done()
		conn, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("hijack outage target", err)
			return
		}
		defer conn.Close()
		target.mu.Lock()
		if _, exists := target.sockets[index]; exists {
			t.Error("visitor request replayed at target", index)
		}
		target.sockets[index] = conn
		target.mu.Unlock()
		defer func() { target.closed <- ingressPeerTargetClosure{index, time.Now()} }()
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

func (target *ingressPeerOutageTarget) requireOpen(t *testing.T) {
	t.Helper()
	select {
	case closure := <-target.closed:
		t.Fatalf("target %d closed before authority changed at %s", closure.index, closure.at)
	default:
	}
}

func (target *ingressPeerOutageTarget) requireOpenUntil(t *testing.T, until time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case closure := <-target.closed:
		t.Fatalf("target %d closed %s before its authority deadline", closure.index, until.Sub(closure.at))
	case <-timer.C:
	}
}

func (target *ingressPeerOutageTarget) requireClosed(t *testing.T, until, earliest time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	seen := make(map[int]bool)
	for len(seen) < 2 {
		select {
		case closure := <-target.closed:
			if closure.at.Before(earliest) || seen[closure.index] {
				t.Fatal("target closed early or duplicate closure", closure)
			}
			seen[closure.index] = true
		case <-timer.C:
			t.Fatal("current authority did not close both target sockets", seen)
		}
	}
}

type ingressPeerOutageVisitor struct {
	connection *tls.Conn
	reader     *bufio.Reader
}

type ingressPeerOutageFixture struct {
	f            *privateSeparatedFixture
	service      controlv1.Service
	runtime      *ingressRuntime
	packets      [2]*connectorDirectPacketConn
	observations [2]*connectorDirectObservation
	targets      *ingressPeerOutageTarget
	visitors     [2]ingressPeerOutageVisitor
}

func newIngressPeerOutageFixture(t *testing.T, configure ...func(*privateSeparatedFixture)) *ingressPeerOutageFixture {
	t.Helper()
	target := newIngressPeerOutageTarget(t)
	f, service, runtime, packets, observations := ingressPeerFixture(t, pathselection.PreferDirect, controlv1.ServiceProtocolHTTP,
		strings.TrimPrefix(target.server.URL, "http://"), configure...)
	outage := &ingressPeerOutageFixture{f: f, service: service, runtime: runtime, packets: packets, observations: observations, targets: target}
	t.Cleanup(func() {
		for _, visitor := range outage.visitors {
			if visitor.connection != nil {
				_ = visitor.connection.Close()
			}
		}
	})
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	for index := range outage.visitors {
		raw, err := dial(t.Context(), "tcp", net.JoinHostPort(service.Endpoint.Hostname, "443"))
		if err != nil {
			t.Fatal(err)
		}
		conn := tls.Client(raw, &tls.Config{RootCAs: f.visitorRoots.RootCAs, ServerName: service.Endpoint.Hostname, MinVersion: tls.VersionTLS13})
		reader := bufio.NewReader(conn)
		outage.visitors[index] = ingressPeerOutageVisitor{conn, reader}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(conn, "GET /%d HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", index, service.Endpoint.Hostname); err != nil {
			t.Fatal("open outage visitor", err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal("read outage upgrade", err)
		}
		if response.StatusCode != http.StatusSwitchingProtocols {
			_ = response.Body.Close()
			t.Fatal("outage upgrade rejected", response.StatusCode)
		}
		_ = conn.SetDeadline(time.Time{})
	}
	privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
		snapshot := runtime.forwarder.PeerSnapshot()
		return snapshot.Peers == 1 && snapshot.Visitors == 2 && snapshot.HealthyCarriers == 2, nil
	})
	outage.echo(t, "before direct")
	packets[0].blockDirect.Store(false)
	waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
	outage.echo(t, "before relay loss")
	return outage
}

func (f *ingressPeerOutageFixture) echo(t *testing.T, phase string) {
	t.Helper()
	for index, visitor := range f.visitors {
		_ = visitor.connection.SetDeadline(time.Now().Add(5 * time.Second))
		message := fmt.Sprintf("%s visitor %d\n", phase, index)
		if _, err := io.WriteString(visitor.connection, message); err != nil {
			t.Fatal("retained outage visitor write", index, err)
		}
		got, err := visitor.reader.ReadString('\n')
		if err != nil || got != message {
			t.Fatal("retained outage visitor response", index, got, err)
		}
		_ = visitor.connection.SetDeadline(time.Time{})
	}
	f.requireExactRequests(t)
}

func (f *ingressPeerOutageFixture) loseRelays(t *testing.T, direct bool) {
	t.Helper()
	for slot := range 2 {
		_ = stopRebindingRelay(t, f.f, fmt.Sprintf("private-relay-%d", slot))
	}
	lost := time.Now()
	privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
		return f.runtime.forwarder.PeerSnapshot().HealthyCarriers == 0 && f.runtime.server.RoutingObservedAt().After(lost), nil
	})
	f.targets.requireOpen(t)
	if !direct {
		f.packets[0].blockDirect.Store(true)
	}
}

func (f *ingressPeerOutageFixture) queueUndeliverable(t *testing.T) {
	t.Helper()
	for _, visitor := range f.visitors {
		_ = visitor.connection.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(visitor.connection, "must not reach target\n"); err != nil {
			t.Fatal("buffer visitor bytes during outage", err)
		}
		_ = visitor.connection.SetWriteDeadline(time.Time{})
	}
}

func (f *ingressPeerOutageFixture) requireVisitorsClosed(t *testing.T) {
	t.Helper()
	for index, visitor := range f.visitors {
		_ = visitor.connection.SetReadDeadline(time.Now().Add(8 * time.Second))
		_, err := visitor.reader.ReadByte()
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatal("authority change did not close visitor", index, err)
		}
	}
}

func (f *ingressPeerOutageFixture) requireExactRequests(t *testing.T) {
	t.Helper()
	if f.targets.requests.Load() != 2 {
		t.Fatal("relay outage replayed an application request", f.targets.requests.Load())
	}
}
