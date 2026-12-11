package peer

import (
	"bytes"
	"context"
	"flag"
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil"
)

var (
	resourcePeers    = flag.Int("tnl-peer-resource-peers", 1, "independent peer pairs to measure")
	resourceVisitors = flag.Int("tnl-peer-resource-visitors", 96, "visitor streams per peer pair")
)

type peerResourceSample struct {
	heap, stack, allocated uint64
	goroutines             int
}

func samplePeerResources() peerResourceSample {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return peerResourceSample{stats.HeapAlloc, stats.StackInuse, stats.TotalAlloc, runtime.NumGoroutine()}
}

// measure both endpoints in one process, without target sockets or outer relay
// transports. the production stream-credit policy and delivery workers are real.
func TestLoadPeerResources(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	if *resourcePeers < 1 || *resourcePeers > 32 || *resourceVisitors < 1 || *resourceVisitors > 512 {
		t.Fatal("resource workload requires 1–32 peer pairs and 1–512 visitors per pair")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	serverTLS, trust := peerTLS(t)
	clientConfig, err := ServiceSessionConfig(*resourceVisitors, true)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, err := ServiceSessionConfig(*resourceVisitors, false)
	if err != nil {
		t.Fatal(err)
	}
	baseline := samplePeerResources()
	started := time.Now()
	pairs := make([]*sessionTestPair, *resourcePeers)
	visitors := make([][2]*DeliveryConn, 0, *resourcePeers**resourceVisitors)
	for index := range pairs {
		p := newSessionPacketPair(t, ctx)
		listener, err := p.transports[1].Listen(serverTLS, serverConfig)
		if err != nil {
			t.Fatal(err)
		}
		p.sessions[0], _, err = p.transports[0].Dial(ctx, trust, clientConfig)
		if err == nil {
			p.sessions[1], _, err = listener.Accept(ctx)
		}
		if closeErr := listener.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		pairs[index] = p
	}
	peers := samplePeerResources()
	for _, p := range pairs {
		for range *resourceVisitors {
			visitors = append(visitors, deliveryTestConns(t, ctx, p))
		}
	}
	idle := samplePeerResources()
	setup := time.Since(started)
	payload := bytes.Repeat([]byte{0x42}, int(serverConfig.MaxStreamReceiveWindow))
	for _, visitor := range visitors {
		for side := range 2 {
			if _, err := visitor[side].Write(payload); err != nil {
				t.Fatal(err)
			}
		}
	}
	buffered := samplePeerResources()
	for _, visitor := range visitors {
		for side := range 2 {
			if _, err := io.CopyN(io.Discard, visitor[side], int64(len(payload))); err != nil {
				t.Fatal(err)
			}
		}
	}
	report := func(stage string, sample peerResourceSample) {
		t.Logf("runtime=%s/%s endpoints=%d visitors=%d stage=%s live_heap_bytes=%d stack_bytes=%d allocated_bytes=%d goroutines=%d",
			runtime.GOOS, runtime.GOARCH, 2*len(pairs), len(visitors), stage,
			int64(sample.heap)-int64(baseline.heap), int64(sample.stack)-int64(baseline.stack),
			sample.allocated-baseline.allocated, sample.goroutines-baseline.goroutines)
	}
	report("peers", peers)
	report("idle-visitors", idle)
	report("buffered-visitors", buffered)
	t.Logf("setup=%s per_endpoint_receive_credit_bytes=%d per_stream_receive_credit_bytes=%d buffered_application_bytes=%d",
		setup, serverConfig.MaxConnectionReceiveWindow, serverConfig.MaxStreamReceiveWindow, 2*len(visitors)*len(payload))
	// cancel before joining so this measurement excludes graceful drain waits.
	cancel()
	for _, visitor := range visitors {
		for _, connection := range visitor {
			_ = connection.Close()
		}
	}
	for _, p := range pairs {
		for side := range 2 {
			_ = p.sessions[side].Close()
			_ = p.transports[side].Close()
			_ = p.packets[side].Close()
		}
	}
	runtime.KeepAlive(visitors)
}
