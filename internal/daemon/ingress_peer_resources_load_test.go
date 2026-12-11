package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

var ingressResourceVisitors = flag.Int("tnl-ingress-resource-visitors", 96, "retained public visitors to measure")

type ingressResourceSample struct {
	heap, stack, allocated uint64
	goroutines             int
}

func sampleIngressResources() ingressResourceSample {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return ingressResourceSample{stats.HeapAlloc, stats.StackInuse, stats.TotalAlloc, runtime.NumGoroutine()}
}

func TestLoadIngressPeerResources(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	if *ingressResourceVisitors < 1 || *ingressResourceVisitors > 128 {
		t.Fatal("resource workload requires 1–128 visitors within this fixture's relay capacity")
	}
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			var active atomic.Int64
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				connection, buffer, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				active.Add(1)
				defer active.Add(-1)
				defer connection.Close()
				_, _ = io.WriteString(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				if buffer.Flush() == nil {
					_, _ = io.Copy(connection, buffer)
				}
			}))
			defer target.Close()
			baseline := sampleIngressResources()
			f, service, ingress, _, _ := ingressPeerFixture(t, pathselection.Auto, controlv1.ServiceProtocolHTTP, strings.TrimPrefix(target.URL, "http://"), func(f *privateSeparatedFixture) {
				f.publisherTCPOnly = transport == "wss"
			})
			report := func(stage string, sample ingressResourceSample) {
				t.Logf("runtime=%s/%s transport=%s stage=%s visitors=%d peers=%d relay_connections=%d live_heap_bytes=%d stack_bytes=%d allocated_bytes=%d goroutines=%d",
					runtime.GOOS, runtime.GOARCH, transport, stage, active.Load(), ingress.forwarder.PeerSnapshot().Peers, ingress.forwarder.PoolSnapshot().RelayConnections,
					int64(sample.heap)-int64(baseline.heap), int64(sample.stack)-int64(baseline.stack),
					sample.allocated-baseline.allocated, sample.goroutines-baseline.goroutines)
			}
			report("serving", sampleIngressResources())
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			dial := workloadPublicEndpointDialer(t, ingress.server, 443)
			visitors := make([]*tls.Conn, 0, *ingressResourceVisitors)
			defer func() {
				for _, visitor := range visitors {
					_ = visitor.Close()
				}
			}()
			for index := range *ingressResourceVisitors {
				raw, err := dial(ctx, "tcp", net.JoinHostPort(service.Endpoint.Hostname, "443"))
				if err != nil {
					t.Fatal(err)
				}
				visitor := tls.Client(raw, &tls.Config{RootCAs: f.visitorRoots.RootCAs, ServerName: service.Endpoint.Hostname, MinVersion: tls.VersionTLS13})
				visitors = append(visitors, visitor)
				_ = visitor.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := fmt.Fprintf(visitor, "GET /%d HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", index, service.Endpoint.Hostname); err != nil {
					t.Fatal(err)
				}
				reader := bufio.NewReader(visitor)
				response, err := http.ReadResponse(reader, nil)
				if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
					t.Fatal("public upgrade failed", response, err)
				}
				if _, err := visitor.Write([]byte{42}); err != nil {
					t.Fatal(err)
				}
				if value, err := reader.ReadByte(); err != nil || value != 42 {
					t.Fatal("target echo failed", err)
				}
				_ = visitor.SetDeadline(time.Time{})
				if index == 0 {
					report("first-visitor", sampleIngressResources())
				}
			}
			if active.Load() != int64(len(visitors)) {
				t.Fatal("resource sample lost retained target sockets", active.Load())
			}
			report("idle-visitors", sampleIngressResources())
			for _, visitor := range visitors {
				_ = visitor.Close()
			}
			privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
				return active.Load() == 0 && ingress.forwarder.PeerSnapshot().Visitors == 0, nil
			})
			report("visitors-joined", sampleIngressResources())
			t.Log("includes native control, ingress, two relays, publisher, visitor TLS, target sockets and fixture workers; excludes PostgreSQL, kernel buffers and JavaScript-host memory")
		})
	}
}
