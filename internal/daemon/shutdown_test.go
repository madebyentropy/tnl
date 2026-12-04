package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	controlpublic "github.com/madebyentropy/tnl/internal/control/api/public"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestControlHTTPShutdownUsesDrainBudget(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "private"}[private], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, release := make(chan struct{}), make(chan struct{})
				d, client := newControlShutdownFixture(t, private, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(started)
					select {
					case <-release:
						if dctx := r.Context().Err(); dctx != nil {
							t.Error("admitted request was canceled before its drain deadline", dctx)
						}
						_, _ = io.WriteString(w, "completed")
					case <-r.Context().Done():
						t.Error("admitted request canceled during drain")
					}
				}))
				requestDone := make(chan error, 1)
				go func() {
					response, err := client.Get("http://control.test/hold")
					if err == nil {
						body, readErr := io.ReadAll(response.Body)
						err = errors.Join(readErr, response.Body.Close())
						if response.StatusCode != http.StatusOK || string(body) != "completed" {
							t.Errorf("drained response = %s, %q", response.Status, body)
						}
					}
					requestDone <- err
				}()
				<-started
				shutdownDone := make(chan error, 1)
				go func() { shutdownDone <- d.shutdown(10 * time.Second) }()
				synctest.Wait()
				if !d.draining.Load() {
					t.Fatal("control stayed ready during shutdown")
				}
				time.Sleep(7 * time.Second)
				synctest.Wait()
				if d.ctx.Err() != nil {
					t.Fatal("component lifetime ended before the configured HTTP drain")
				}
				close(release)
				if err := <-requestDone; err != nil {
					t.Fatal(err)
				}
				if err := <-shutdownDone; err != nil {
					t.Fatal(err)
				}
				if d.ctx.Err() == nil {
					t.Fatal("component lifetime survived shutdown")
				}
			})
		})
	}
}

func TestControlHTTPShutdownCancelsRequestsAtDrainDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, canceled := make(chan struct{}), make(chan struct{})
		d, client := newControlShutdownFixture(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
			close(canceled)
		}))
		requestDone := make(chan error, 1)
		go func() {
			response, err := client.Get("http://control.test/hold")
			if response != nil {
				_ = response.Body.Close()
			}
			requestDone <- err
		}()
		<-started
		shutdownDone := make(chan error, 1)
		go func() { shutdownDone <- d.shutdown(time.Second) }()
		synctest.Wait()
		if d.ctx.Err() != nil {
			t.Fatal("workers stopped before the HTTP drain deadline")
		}
		if err := <-shutdownDone; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown deadline = %v", err)
		}
		<-canceled
		if err := <-requestDone; err == nil {
			t.Fatal("expired request completed successfully")
		}
	})
}

func TestControlHTTPShutdownDoesNotDrainUnstartedRequests(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "private"}[private], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, _ := newControlShutdownFixture(t, private, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("unused connection reached a request handler")
				}))
				server, listener := d.controlServer, d.controlListener
				if private {
					server, listener = d.privateControlServer, d.privateControlListener
				}
				accepted := make(chan struct{})
				previous := server.ConnState
				server.ConnState = func(conn net.Conn, state http.ConnState) {
					if previous != nil {
						previous(conn, state)
					}
					if state == http.StateNew {
						close(accepted)
					}
				}
				pending, client := net.Pipe()
				defer client.Close()
				if !listener.(*connectionListener).Enqueue(pending) {
					t.Fatal("unused connection was not accepted")
				}
				<-accepted
				// no http bytes arrive; this also models an unfinished tls handshake.
				if err := d.shutdown(time.Second); err != nil {
					t.Fatal("unused connection consumed the admitted-request drain", err)
				}
			})
		})
	}
}

func TestControlHTTPShutdownClosesUnusedTLSWithoutWaitingForPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ca := newTestCertificateAuthority(t)
		material := ca.issue(t, "control.test")
		certificate, err := tls.X509KeyPair(material.certificatePEM, material.privateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		rawServer, rawClient := net.Pipe()
		defer rawClient.Close()
		defer rawServer.Close()
		server := tls.Server(rawServer, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}})
		client := tls.Client(rawClient, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.roots, ServerName: "control.test"})
		pending := &controlHTTPPending{connections: make(map[net.Conn]struct{})}
		pending.observe(server, http.StateNew)
		handshakeDone := make(chan error, 1)
		go func() { handshakeDone <- server.HandshakeContext(t.Context()) }()
		if err := client.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-handshakeDone; err != nil {
			t.Fatal(err)
		}
		// the handshake finished, but neither peer starts an http request or
		// reads tls close notifications.
		start := time.Now()
		pending.close()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("unused tls close waited for its peer: %s", elapsed)
		}
		late, latePeer := net.Pipe()
		defer latePeer.Close()
		pending.observe(late, http.StateNew)
		if _, err := latePeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("connection accepted during shutdown stayed open", err)
		}
	})
}

func TestControlHTTPShutdownWatchReconnectsToAnotherReplica(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &shutdownWatchStore{compared: make(chan struct{}, 1)}
		startReplica := func() (*daemon, *clientcontrol.Client) {
			mux := http.NewServeMux()
			d, httpClient := newControlShutdownFixture(t, false, mux)
			watch := controlpublic.NewPublisherWatch(store)
			watchLifetime, stopWatch := context.WithCancel(d.ctx)
			d.stopPublisherWatch = stopWatch
			d.start("run publisher watch", func() error { return watch.Run(watchLifetime) })
			handler, err := controlpublic.NewHandler(controlpublic.Config{
				PublisherWatch: watch, AcceptingNewWork: func() bool { return !d.draining.Load() },
			}, controlpublic.Stores{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			mux.Handle("/", handler)
			client, err := clientcontrol.New("http://127.0.0.1:8080", httpClient, "")
			if err != nil {
				t.Fatal(err)
			}
			return d, client
		}
		d, client := startReplica()
		runs := []controlv1.PublisherWatchRun{{
			ServiceId: "svc_0000000000000000000000", ServiceRunId: "srun_0000000000000000000000",
			RunNumber: 1, RunToken: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ConnectorRevision: new(int64(0)),
			PolicyBookmark: new(strings.Repeat("0", 64)),
		}}
		requestDone := make(chan error, 1)
		go func() {
			_, err := client.WatchPublisherRuns(t.Context(), runs)
			requestDone <- err
		}()
		select {
		case <-store.compared:
		case err := <-requestDone:
			t.Fatal("watch failed before reaching its store", err)
		}
		shutdownDone := make(chan error, 1)
		start := time.Now()
		go func() { shutdownDone <- d.shutdown(30 * time.Second) }()
		if err := <-requestDone; !errors.Is(err, clientcontrol.ErrUnavailable) {
			t.Fatalf("watch did not receive a retryable response: %v", err)
		}
		if err := <-shutdownDone; err != nil {
			t.Fatal(err)
		}
		if time.Since(start) >= time.Second {
			t.Fatal("watch consumed the HTTP drain budget")
		}
		store.revision.Store(1)
		other, reconnected := startReplica()
		changes, err := reconnected.WatchPublisherRuns(t.Context(), runs)
		if err != nil || len(changes) != 1 || changes[0].ConnectorRevision != 1 ||
			changes[0].ServiceRunId != runs[0].ServiceRunId {
			t.Fatal("reconnected watch lost its original bookmark", changes, err)
		}
		if err := other.shutdown(time.Second); err != nil {
			t.Fatal(err)
		}
	})
}

type shutdownWatchStore struct {
	revision atomic.Int64
	compared chan struct{}
}

func (*shutdownWatchStore) AuthorizeConnectorPeerWatches(_ context.Context, runs []controlv1.PublisherWatchRun) ([]error, error) {
	return make([]error, len(runs)), nil
}

func (s *shutdownWatchStore) CompareConnectorPeerWatchVersions(_ context.Context, seen []controlstate.ConnectorPeerWatchVersion) ([]controlstate.ConnectorPeerWatchVersion, error) {
	var changes []controlstate.ConnectorPeerWatchVersion
	for _, scope := range seen {
		if current := s.revision.Load(); current != scope.Revision {
			changes = append(changes, controlstate.ConnectorPeerWatchVersion{
				RunID: scope.RunID, Revision: current, PolicyBookmark: strings.Repeat("0", 64),
			})
		}
	}
	select {
	case s.compared <- struct{}{}:
	default:
	}
	return changes, nil
}

// in-memory sockets let synctest cross the old six-second limit without sleeps
// on wall-clock time, while exercising net/http request and connection shutdown.
func newControlShutdownFixture(t *testing.T, private bool, handler http.Handler) (*daemon, *http.Client) {
	t.Helper()
	lifetime, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	d := &daemon{ctx: lifetime, cancel: cancel, componentDone: make(chan error, 1)}
	listener := newConnectionListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
	server := controlHTTPServer(handler, nil)
	if private {
		d.privateControlServer, d.privateControlListener = server, listener
	} else {
		d.controlServer, d.controlListener = server, listener
	}
	d.start("serve control fixture", func() error {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	})
	d.start("join control worker", func() error {
		<-lifetime.Done()
		return nil
	})
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		server, client := net.Pipe()
		if !listener.Enqueue(server) {
			_ = server.Close()
			_ = client.Close()
			return nil, net.ErrClosed
		}
		return controlShutdownConnection{Conn: client, peer: listener.Addr()}, nil
	}}
	t.Cleanup(transport.CloseIdleConnections)
	t.Cleanup(func() { _ = server.Close() })
	return d, &http.Client{Transport: transport}
}

// preserve the fixture's loopback endpoint while net.Pipe supplies deterministic
// in-memory I/O for synctest.
type controlShutdownConnection struct {
	net.Conn
	peer net.Addr
}

func (c controlShutdownConnection) RemoteAddr() net.Addr { return c.peer }
