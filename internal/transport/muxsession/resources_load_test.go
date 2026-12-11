package muxsession

import (
	"context"
	"flag"
	"io"
	"runtime"
	"testing"
	"time"
)

var (
	resourceSessions = flag.Int("tnl-transport-resource-sessions", 8, "outer transport pairs to measure")
	resourceStreams  = flag.Int("tnl-transport-resource-streams", 16, "shared peer streams per outer transport")
)

type transportResourceSample struct {
	heap, stack, allocated uint64
	goroutines             int
}

func sampleTransportResources() transportResourceSample {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return transportResourceSample{stats.HeapAlloc, stats.StackInuse, stats.TotalAlloc, runtime.NumGoroutine()}
}

// real authenticated outer transports, including their TLS listeners and
// fixture workers. inner QUIC peers and application connections are excluded.
func MeasureTransportResources(t *testing.T) {
	if *resourceSessions < 1 || *resourceSessions > 128 || *resourceStreams < 1 || *resourceStreams > 256 {
		t.Fatal("resource workload requires 1–128 transport pairs and 1–256 streams per pair")
	}
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			baseline := sampleTransportResources()
			pairs := make([][2]Session, *resourceSessions)
			for index := range pairs {
				if transport == "quic" {
					pairs[index][0], pairs[index][1] = newQUICPairLifetime(t, nil, nil, 2*time.Minute)
				} else {
					pairs[index][0], pairs[index][1] = newWebSocketPairLifetime(t, 2*time.Minute)
				}
			}
			idle := sampleTransportResources()
			streams := make([][2]Stream, 0, len(pairs)**resourceStreams)
			for _, pair := range pairs {
				for range *resourceStreams {
					client, err := pair[0].OpenStream(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := client.Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
					server, err := pair[1].AcceptStream(ctx)
					if err != nil {
						t.Fatal(err)
					}
					var first [1]byte
					if _, err := io.ReadFull(server, first[:]); err != nil || first[0] != 1 {
						t.Fatal("outer stream did not deliver its first byte", err)
					}
					streams = append(streams, [2]Stream{client, server})
				}
			}
			open := sampleTransportResources()
			for stage, sample := range map[string]transportResourceSample{"transports": idle, "peer-streams": open} {
				t.Logf("runtime=%s/%s transport=%s endpoints=%d streams=%d stage=%s live_heap_bytes=%d stack_bytes=%d allocated_bytes=%d goroutines=%d",
					runtime.GOOS, runtime.GOARCH, transport, 2*len(pairs), len(streams), stage,
					int64(sample.heap)-int64(baseline.heap), int64(sample.stack)-int64(baseline.stack),
					sample.allocated-baseline.allocated, sample.goroutines-baseline.goroutines)
			}
			for _, pair := range pairs {
				for _, session := range pair {
					_ = session.Close()
				}
			}
			runtime.KeepAlive(streams)
		})
	}
}
