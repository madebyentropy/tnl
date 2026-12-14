//go:build darwin || linux

package daemon

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/peer"
)

var connectorUDPStreamBytes = flag.Int64("tnl-connector-udp-stream-bytes", 8<<20, "application bytes per direction and retained connection in the connector UDP streaming workload")

// fixed-size streams separate bandwidth from request/response latency. all
// paths use the same target, bytes, digest checks, half-close and final reply.
func TestLoadConnectorUDPStreaming(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	if *connectorUDPStreamBytes < 64<<10 || *connectorUDPStreamBytes > 1<<30 {
		t.Fatal("connector UDP streaming requires 64 KiB–1 GiB per direction and connection")
	}
	for _, path := range []string{"direct-tcp", string(pathselection.Auto), string(pathselection.PreferDirect)} {
		t.Run(path, func(t *testing.T) {
			var dial string
			measure := func(work func()) { work() }
			if path == "direct-tcp" {
				dial = startConnectorUDPStreamTargetAt(t, newRuntimeTopology(t), "127.0.0.1:0", false)
			} else {
				f := newConnectorDirectFixture(t)
				target := startConnectorUDPStreamTargetAt(t, f.owner, "127.0.0.1:0", false)
				observations := connectorDirectObservations(t)
				sockets, packets := connectorDirectSockets(t, f, nil)
				prepared := startConnectorDirectRuntime(t, f, target, sockets, connectorDirectOptions(observations), pathselection.Mode(path))
				defer prepared.stop()
				dial = prepared.listener.Addr().String()
				warm, err := net.DialTimeout("tcp", dial, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				_, err = connectorUDPStreamExchange(warm, 'b', 64)
				if err = errors.Join(err, warm.Close()); err != nil {
					t.Fatal("stream warmup", err)
				}
				waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
				before := readRebindingObservation(t, f, prepared.service.Id)
				defer assertConnectorDirectOwner(t, f, prepared, before, false)
				measure = func(work func()) { connectorDirectOnly(t, packets, work) }
			}
			for _, direction := range []byte{'u', 'd', 'b'} {
				for _, workers := range []int{1, 16} {
					t.Run(fmt.Sprintf("direction=%c/workers=%d", direction, workers), func(t *testing.T) {
						measure(func() { measureConnectorUDPStream(t, dial, direction, workers, *connectorUDPStreamBytes) })
					})
				}
			}
		})
	}
}

func measureConnectorUDPStream(t *testing.T, address string, direction byte, workers int, count int64) {
	t.Helper()
	connections := make([]net.Conn, workers)
	for index := range connections {
		connection, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		connections[index] = connection
		defer connection.Close()
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	cpu, started := connectorUDPCPU(t), time.Now()
	results := make(chan error, workers)
	for _, connection := range connections {
		go func() {
			_, err := connectorUDPStreamExchange(connection, direction, count)
			results <- err
		}()
	}
	for range connections {
		if err := <-results; err != nil {
			t.Error("stream exchange", err)
		}
	}
	elapsed := time.Since(started)
	cpu = connectorUDPCPU(t) - cpu
	runtime.ReadMemStats(&after)
	total := count * int64(workers)
	if direction == 'b' {
		total *= 2
	}
	t.Logf("connector_udp_stream direction=%c workers=%d bytes=%d elapsed=%s mbits_per_second=%.3f cpu=%s allocated_bytes=%d allocations=%d",
		direction, workers, total, elapsed, float64(total)*8/elapsed.Seconds()/1e6, cpu, after.TotalAlloc-before.TotalAlloc, after.Mallocs-before.Mallocs)
}
