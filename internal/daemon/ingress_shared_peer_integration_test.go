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
	open := func(index int) error {
		raw, err := dial(ctx, "tcp", net.JoinHostPort(service.Endpoint.Hostname, "443"))
		if err != nil {
			return err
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
			return err
		}
		visitors[index] = visitor{connection, reader}
		return nil
	}
	for index := range count {
		workers.Go(func() { results <- open(index) })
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
	active, expectedRequests := count, int32(count)
	check := func(phase string) {
		t.Helper()
		for index, v := range visitors {
			if v.connection == nil {
				continue
			}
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
		if got := requests.Load(); got != expectedRequests {
			t.Fatal("carrier repair reopened application requests", got)
		}
		snapshot := runtime.forwarder.PeerSnapshot()
		if snapshot.Peers != 1 || snapshot.Visitors != int64(active) {
			t.Fatal("carrier repair replaced the shared peer", snapshot)
		}
	}
	check("before visitor retirement")
	// the first visitor does not own the peer. keep all its siblings, then
	// admit a new visitor while each failed relay is still being repaired.
	for cycle := range 2 {
		for slot := range 2 {
			_ = visitors[0].connection.Close()
			visitors[0] = visitor{}
			active--
			privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
				return runtime.forwarder.PeerSnapshot().Visitors == int64(active), nil
			})
			resume := stopRebindingRelay(t, f, fmt.Sprintf("private-relay-%d", slot))
			check(fmt.Sprintf("cycle %d relay %d lost", cycle, slot))
			if err := open(0); err != nil {
				t.Fatal("new visitor during carrier repair", err)
			}
			active++
			expectedRequests++
			resume()
			privateWait(t, 20*time.Second, func(context.Context) (bool, error) {
				return runtime.forwarder.PeerSnapshot().HealthyCarriers == 2, nil
			})
			check(fmt.Sprintf("cycle %d relay %d repaired", cycle, slot))
		}
	}
}
