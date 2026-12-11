//go:build darwin || linux

package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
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
				dial = startConnectorUDPStreamTarget(t, newRuntimeTopology(t))
			} else {
				f := newConnectorDirectFixture(t)
				target := startConnectorUDPStreamTarget(t, f.owner)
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

func startConnectorUDPStreamTarget(t *testing.T, owner *runtimeTopology) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	var mu sync.Mutex
	active := make(map[net.Conn]struct{})
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			active[connection] = struct{}{}
			mu.Unlock()
			workers.Go(func() {
				defer connection.Close()
				defer func() { mu.Lock(); delete(active, connection); mu.Unlock() }()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Minute))
				var header [9]byte
				n, err := io.ReadFull(connection, header[:])
				if n == 0 && err == io.EOF {
					// publisher target-health checks open and close TCP without
					// application bytes. measured connections require a full reply.
					return
				}
				if err != nil {
					t.Error("stream target header", err)
					return
				}
				direction, count := header[0], int64(binary.BigEndian.Uint64(header[1:]))
				if count < 1 || count > 1<<30 || direction != 'u' && direction != 'd' && direction != 'b' {
					t.Error("invalid stream target request")
					return
				}
				sent := make(chan error, 1)
				go func() {
					var err error
					if direction != 'u' {
						_, err = io.CopyN(connection, &connectorUDPStreamSource{}, count)
					}
					sent <- err
				}()
				digest := sha256.New()
				var readErr error
				if direction != 'd' {
					_, readErr = io.CopyN(digest, connection, count)
				}
				var tail [1]byte
				n, endErr := connection.Read(tail[:])
				writeErr := <-sent
				if readErr != nil || writeErr != nil || n != 0 || endErr != io.EOF {
					t.Errorf("stream target bytes: read=%v write=%v end=%d/%v", readErr, writeErr, n, endErr)
					return
				}
				if _, err := connection.Write(digest.Sum(nil)); err != nil {
					t.Error("stream target final digest", err)
				}
			})
		}
	}()
	owner.cleanupResource(t, func() {
		_ = listener.Close()
		<-accepted
		mu.Lock()
		for connection := range active {
			_ = connection.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	return listener.Addr().String()
}

// avoid io.Copy's TCP splice fast path so direct TCP includes the same userspace
// copy and digest work as the connector path.
type connectorUDPStreamSource struct{ next byte }

func (s *connectorUDPStreamSource) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = s.next
		s.next++
	}
	return len(buffer), nil
}

func connectorUDPStreamExchange(connection net.Conn, direction byte, count int64) (int64, error) {
	_ = connection.SetDeadline(time.Now().Add(2 * time.Minute))
	var header [9]byte
	header[0] = direction
	binary.BigEndian.PutUint64(header[1:], uint64(count))
	if _, err := connection.Write(header[:]); err != nil {
		return 0, err
	}
	written := make(chan error, 1)
	sentDigest := sha256.New()
	go func() {
		var err error
		if direction != 'd' {
			_, err = io.CopyN(io.MultiWriter(connection, sentDigest), &connectorUDPStreamSource{}, count)
		}
		written <- errors.Join(err, connection.(*net.TCPConn).CloseWrite())
	}()
	receivedDigest := sha256.New()
	if direction != 'u' {
		if _, err := io.CopyN(receivedDigest, connection, count); err != nil {
			_ = connection.Close()
			<-written
			return 0, err
		}
		// hash the same deterministic source without retaining the payload
		// or replacing real socket traffic.
		expected := sha256.New()
		_, _ = io.CopyN(expected, &connectorUDPStreamSource{}, count)
		if !bytes.Equal(receivedDigest.Sum(nil), expected.Sum(nil)) {
			_ = connection.Close()
			<-written
			return 0, fmt.Errorf("stream download changed application bytes")
		}
	}
	if err := <-written; err != nil {
		return 0, err
	}
	var reply [sha256.Size]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil {
		return 0, err
	}
	if !bytes.Equal(reply[:], sentDigest.Sum(nil)) {
		return 0, fmt.Errorf("stream upload changed application bytes")
	}
	var tail [1]byte
	if n, err := connection.Read(tail[:]); n != 0 || err != io.EOF {
		return 0, fmt.Errorf("stream final bytes: %d/%v", n, err)
	}
	if direction == 'b' {
		count *= 2
	}
	return count, nil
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
