//go:build darwin || linux

package daemon

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/peer"
)

var connectorUDPMeasure = flag.Duration("tnl-connector-udp-measure", 5*time.Second, "connector UDP measurement window per payload/concurrency")

// use this identical workload on both comparison commits. the real connector,
// publisher, target sockets, ICE, authentication and QUIC remain in the path.
func TestLoadConnectorUDP(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	if *connectorUDPMeasure < time.Second || *connectorUDPMeasure > 30*time.Second {
		t.Fatal("connector UDP measurement requires 1s–30s per window")
	}
	t.Logf("connector_udp_environment go=%s os=%s arch=%s gomaxprocs=%d window=%s", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), *connectorUDPMeasure)
	for _, mode := range []pathselection.Mode{pathselection.Auto, pathselection.PreferDirect} {
		t.Run(string(mode), func(t *testing.T) {
			f := newConnectorDirectFixture(t)
			target := startPrivateEchoTarget(t, f.owner)
			observations := connectorDirectObservations(t)
			sockets, packets := connectorDirectSockets(t, f, nil)
			started := time.Now()
			prepared := startConnectorDirectRuntime(t, f, target.address, sockets, connectorDirectOptions(observations), mode)
			defer prepared.stop()
			connections := make([]net.Conn, 16)
			defer func() {
				for _, conn := range connections {
					if conn != nil {
						_ = conn.Close()
					}
				}
			}()
			for index := range connections {
				conn, err := net.DialTimeout("tcp", prepared.listener.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				connections[index] = conn
				connectorDirectExchange(t, conn, fmt.Sprintf("udp-owner-%d\n", index))
			}
			ready := time.Since(started)
			owner := readRebindingObservation(t, f, prepared.service.Id)
			waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
			t.Logf("connector_udp_startup policy=%s relay_application_ready=%s direct_ready=%s", mode, ready, time.Since(started))
			for _, size := range []int{256, 64 << 10} {
				for _, workers := range []int{1, len(connections)} {
					t.Run(fmt.Sprintf("bytes=%d/workers=%d", size, workers), func(t *testing.T) {
						connectorDirectOnly(t, packets, func() {
							// finish path selection before measuring steady UDP; auto
							// may have legitimately retained an equally good relay.
							for index, conn := range connections[:workers] {
								connectorDirectExchange(t, conn, fmt.Sprintf("udp-warm-%d-%d-%d\n", size, workers, index))
							}
							measureConnectorUDP(t, connections[:workers], size, *connectorUDPMeasure)
						})
					})
				}
			}
			packets[0].blockDirect.Store(true)
			lost := time.Now()
			connectorDirectExchange(t, connections[0], "udp-fallback\n")
			fallback := time.Since(lost)
			waitConnectorDirectState(t, observations, peer.ConnectivityRelay)
			packets[0].blockDirect.Store(false)
			recovered := time.Now()
			privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
				for _, observation := range observations {
					observation.mu.Lock()
					ready := observation.succeeded >= 2
					observation.mu.Unlock()
					if !ready {
						return false, nil
					}
				}
				return true, nil
			})
			connectorDirectOnly(t, packets, func() {
				connectorDirectExchange(t, connections[0], "udp-recovered-direct\n")
			})
			t.Logf("connector_udp_recovery policy=%s retained_fallback_exchange=%s direct_recovery=%s", mode, fallback, time.Since(recovered))
			for index, conn := range connections {
				connectorDirectExchange(t, conn, fmt.Sprintf("udp-final-%d\n", index))
				assertConnectorDirectTarget(t, target, []string{fmt.Sprintf("udp-owner-%d\n", index), fmt.Sprintf("udp-final-%d\n", index)})
			}
			assertConnectorDirectOwner(t, f, prepared, owner, false)
		})
	}
}

func TestLoadConnectorUDPDirectTCP(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	if *connectorUDPMeasure < time.Second || *connectorUDPMeasure > 30*time.Second {
		t.Fatal("connector UDP measurement requires 1s–30s per window")
	}
	target := startPrivateEchoTarget(t, newRuntimeTopology(t))
	connections := make([]net.Conn, 16)
	for index := range connections {
		conn, err := net.DialTimeout("tcp", target.address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		connections[index] = conn
	}
	for _, size := range []int{256, 64 << 10} {
		for _, workers := range []int{1, len(connections)} {
			t.Run(fmt.Sprintf("bytes=%d/workers=%d", size, workers), func(t *testing.T) {
				measureConnectorUDP(t, connections[:workers], size, *connectorUDPMeasure)
			})
		}
	}
}

type connectorUDPResult struct {
	rounds  int64
	samples []time.Duration
	err     error
}

func connectorUDPCPU(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Sec+usage.Stime.Sec)*time.Second +
		time.Duration(usage.Utime.Usec+usage.Stime.Usec)*time.Microsecond
}

func measureConnectorUDP(t *testing.T, connections []net.Conn, size int, duration time.Duration) {
	t.Helper()
	payload := bytes.Repeat([]byte{'x'}, size)
	payload[len(payload)-1] = '\n'
	results := make(chan connectorUDPResult, len(connections))
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(len(connections))
	samples := make([]time.Duration, 0, len(connections)*65536)
	workerSamples := make([][]time.Duration, len(connections))
	until := time.Time{}
	for index, conn := range connections {
		workerSamples[index] = make([]time.Duration, 0, 65536)
		go func() {
			reply := make([]byte, size)
			result := connectorUDPResult{samples: workerSamples[index]}
			ready.Done()
			<-start
			for time.Now().Before(until) {
				began := time.Now()
				_ = conn.SetDeadline(until.Add(5 * time.Second))
				if _, err := conn.Write(payload); err != nil {
					result.err = err
					break
				}
				if _, err := io.ReadFull(conn, reply); err != nil {
					result.err = err
					break
				}
				if !bytes.Equal(reply, payload) {
					result.err = fmt.Errorf("connector UDP changed application bytes")
					break
				}
				result.rounds++
				if len(result.samples) < cap(result.samples) {
					result.samples = append(result.samples, time.Since(began))
				}
			}
			results <- result
		}()
	}
	ready.Wait()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cpu := connectorUDPCPU(t)
	began := time.Now()
	until = began.Add(duration)
	close(start)
	var rounds int64
	for range connections {
		result := <-results
		if result.err != nil {
			t.Error("connector UDP workload", result.err)
		}
		rounds += result.rounds
		samples = append(samples, result.samples...)
	}
	elapsed := time.Since(began)
	cpu = connectorUDPCPU(t) - cpu
	runtime.ReadMemStats(&after)
	runtime.GC()
	var live runtime.MemStats
	runtime.ReadMemStats(&live)
	if len(samples) == 0 || rounds == 0 {
		t.Fatal("connector UDP workload produced no measurements")
	}
	slices.Sort(samples)
	t.Logf("connector_udp bytes=%d workers=%d rounds=%d samples=%d elapsed=%s duplex_mbits_per_second=%.3f p50=%s p95=%s p99=%s cpu=%s allocated_bytes=%d allocations=%d goroutines=%d live_heap_delta_bytes=%d",
		size, len(connections), rounds, len(samples), elapsed, float64(2*int64(size)*rounds)*8/elapsed.Seconds()/1e6,
		samples[(len(samples)-1)/2], samples[(95*len(samples)+99)/100-1], samples[(99*len(samples)+99)/100-1],
		cpu, after.TotalAlloc-before.TotalAlloc, after.Mallocs-before.Mallocs, runtime.NumGoroutine(), int64(live.HeapAlloc)-int64(before.HeapAlloc))
	// keep both preallocated sample buffers live across the two heap snapshots.
	// otherwise sampling's own retirement looks like a transport heap reduction.
	runtime.KeepAlive(workerSamples)
}
