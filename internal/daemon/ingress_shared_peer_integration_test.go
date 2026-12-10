package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationIngressPeerShares96WSSVisitorsAcrossRelayRepair(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	const count = 96
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		connection, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = io.WriteString(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if buffer.Flush() != nil {
			return
		}
		_, _ = io.Copy(connection, buffer)
	}))
	defer target.Close()
	claimed := make(chan *publisherservice.Claimed, 8)
	f, service, runtime, _, _ := ingressPeerFixture(t, "", controlv1.ServiceProtocolHTTP, strings.TrimPrefix(target.URL, "http://"), func(f *privateSeparatedFixture) {
		f.publisherTCPOnly = true
		f.publisherConnections = claimed
	})
	for range 2 {
		select {
		case connection := <-claimed:
			if connection.Transport() != tunnel.TransportWSS {
				t.Fatal("publisher did not use real WSS")
			}
		case <-time.After(time.Second):
			t.Fatal("missing publisher transport observation")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	type visitor struct {
		connection *tls.Conn
		reader     *bufio.Reader
	}
	var visitors [count]visitor
	defer func() {
		for _, v := range visitors {
			if v.connection != nil {
				_ = v.connection.Close()
			}
		}
	}()
	results := make(chan error, count)
	var workers sync.WaitGroup
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	for index := range count {
		workers.Go(func() {
			raw, err := dial(ctx, "tcp", net.JoinHostPort(service.Endpoint.Hostname, "443"))
			if err != nil {
				results <- err
				return
			}
			connection := tls.Client(raw, &tls.Config{RootCAs: f.visitorRoots.RootCAs, ServerName: service.Endpoint.Hostname, MinVersion: tls.VersionTLS13})
			_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
			_, err = fmt.Fprintf(connection, "GET /%d HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", index, service.Endpoint.Hostname)
			reader := bufio.NewReader(connection)
			if err == nil {
				var response *http.Response
				response, err = http.ReadResponse(reader, nil)
				if err == nil && response.StatusCode != http.StatusSwitchingProtocols {
					body, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
					err = fmt.Errorf("visitor %d: status %d code=%s body=%q", index, response.StatusCode, response.Header.Get("Tnl-Error-Code"), body)
				}
			}
			if err != nil {
				_ = connection.Close()
				results <- err
				return
			}
			visitors[index] = visitor{connection, reader}
			results <- nil
		})
	}
	workers.Wait()
	for range count {
		if err := <-results; err != nil {
			t.Fatal("shared public startup", err)
		}
	}
	privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
		snapshot := runtime.forwarder.PeerSnapshot()
		return snapshot.Peers == 1 && snapshot.Visitors == count && snapshot.HealthyCarriers == 2, nil
	})
	check := func(phase string) {
		t.Helper()
		for index, v := range visitors {
			_ = v.connection.SetDeadline(time.Now().Add(10 * time.Second))
			message := fmt.Sprintf("%s visitor %d\n", phase, index)
			if _, err := io.WriteString(v.connection, message); err != nil {
				t.Fatal("retained visitor write", index, err)
			}
			response := make([]byte, len(message))
			if _, err := io.ReadFull(v.reader, response); err != nil || string(response) != message {
				t.Fatal("retained visitor response", index, err)
			}
		}
		if got := requests.Load(); got != count {
			t.Fatal("carrier repair reopened application requests", got)
		}
		snapshot := runtime.forwarder.PeerSnapshot()
		if snapshot.Peers != 1 || snapshot.Visitors != count {
			t.Fatal("carrier repair replaced the shared peer", snapshot)
		}
	}
	check("before relay A loss")
	// restart A, then wait for its replacement carrier before losing B. every
	// exchange uses its original visitor and target connection.
	restartRebindingRelay(t, f, "private-relay-0")
	check("after relay A loss")
	privateWait(t, 20*time.Second, func(context.Context) (bool, error) {
		return runtime.forwarder.PeerSnapshot().HealthyCarriers == 2, nil
	})
	restartRebindingRelay(t, f, "private-relay-1")
	check("after relay B loss")
}
