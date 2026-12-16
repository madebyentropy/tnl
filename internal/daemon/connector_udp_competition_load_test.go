//go:build darwin || linux

package daemon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/peer"
)

// hold the stream count, service run and publisher socket constant. first
// move only the echo stream onto a second registration. then divide the
// same bulk work between two peers, still with a dedicated interactive peer.
func TestLoadConnectorUDPCompetition(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	checkConnectorStreamBytes(t)
	for _, count := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("peers=%d", count), func(t *testing.T) {
			f := newConnectorDirectFixture(t)
			target := startConnectorUDPStreamTargetAt(t, f.owner, "127.0.0.1:0", true)
			sockets, packets := connectorSockets(t, f, nil, true, false)
			options := peer.ConnectivityOptions{DisableDirect: true}
			owners := make([]connectorDirectRuntime, count)
			owners[0] = startConnectorDirectRuntime(t, f, target, sockets, [2]peer.ConnectivityOptions{options, options}, pathselection.Auto)
			defer owners[0].stop()
			service := owners[0].service
			for i := 1; i < count; i++ {
				socket, _ := connectorSocket(t, f, nil, true, false)
				owners[i] = startConnectorForPublisher(t, f, service, socket, options, pathselection.Auto)
				defer owners[i].stop()
			}
			dial := func(i int) net.Conn {
				conn, err := net.DialTimeout("tcp", owners[i].listener.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				return conn
			}
			bulk := max(1, count-1)
			streams := make([]net.Conn, connectorUDPWorkers)
			for i := range streams {
				streams[i] = dial(i % bulk)
				defer streams[i].Close()
				referenceUDPExchange(t, streams[i], 'w', i)
			}
			echo := dial(count - 1)
			defer echo.Close()
			if err := competitionEcho(echo, 0); err != nil {
				t.Fatal(err)
			}
			var pairs, runs int
			if err := f.inspect.QueryRowContext(t.Context(), `SELECT count(*), count(DISTINCT service_run_id)
				FROM control.connector_peer_pairs WHERE service_id=$1 AND retired_at IS NULL`, service.Id).Scan(&pairs, &runs); err != nil || pairs != count || runs != 1 {
				t.Fatal("wrong peer or service run count", pairs, runs, err)
			}
			publisher := packets[1]
			sent, read := publisher.protectedSent.Load(), publisher.protectedRead.Load()
			type traffic struct{ tx, rx uint64 }
			before := make([]traffic, count)
			for i, owner := range owners {
				before[i] = traffic{owner.relay.payload.sent.Load(), owner.relay.payload.received.Load()}
			}
			n := uint64(*connectorUDPStreamBytes) * connectorUDPWorkers
			rounds := measureConnectorCompetition(t, streams, echo)
			echoBytes := uint64(rounds) * 260
			for i, owner := range owners {
				var want uint64
				if i < bulk {
					want = n / uint64(bulk)
				}
				if i == count-1 {
					want += echoBytes
				}
				r := owner.relay
				tx, rx := r.payload.sent.Load()-before[i].tx, r.payload.received.Load()-before[i].rx
				t.Logf("connector=%d upload=%d download=%d", i, tx, rx)
				if tx < want || rx < want || r.invalid.Load() != 0 || r.sessions.Load() != 2 || owner.control.selections.Load() != 1 {
					t.Errorf("connector %d did not retain both relay sessions and deliver %d bytes each way", i, want)
				}
			}
			if publisher.protectedSent.Load()-sent < n+echoBytes || publisher.protectedRead.Load()-read < n+echoBytes || publisher.latestAttempt.Load() != 0 {
				t.Error("missing physical publisher UDP delivery")
			}
		})
	}
}

func competitionEcho(conn net.Conn, seq uint64) error {
	var request, reply [260]byte
	binary.BigEndian.PutUint32(request[:4], uint32(len(request)-4))
	binary.BigEndian.PutUint64(request[4:], seq)
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write(request[:]); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply != request {
		return errors.New("interactive echo mismatch")
	}
	return nil
}

func measureConnectorCompetition(t *testing.T, streams []net.Conn, echo net.Conn) int {
	t.Helper()
	start := make(chan struct{})
	done := make(chan struct{})
	count := *connectorUDPStreamBytes
	var samples []time.Duration
	var echoErr error
	var interactive sync.WaitGroup
	interactive.Go(func() {
		<-start
		for {
			select {
			case <-done:
				return
			default:
			}
			began := time.Now()
			if echoErr = competitionEcho(echo, uint64(len(samples)+1)); echoErr != nil {
				return
			}
			samples = append(samples, time.Since(began))
		}
	})
	results := make(chan int64, len(streams))
	for _, conn := range streams {
		go func() {
			<-start
			n, err := connectorUDPStreamExchange(conn, 'b', count)
			if err != nil {
				t.Error(err)
			}
			results <- n
		}()
	}
	var w connectorUDPWindow
	w.start(t)
	close(start)
	var verified int64
	for range streams {
		verified += <-results
	}
	close(done)
	elapsed := time.Since(w.started)
	interactive.Wait()
	if verified != 2*int64(len(streams))*count || echoErr != nil || len(samples) == 0 {
		t.Fatal("incomplete competing transfers", verified, len(samples), echoErr)
	}
	if err := echo.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal("echo half-close", err)
	}
	var tail [1]byte
	if n, err := echo.Read(tail[:]); n != 0 || err != io.EOF {
		t.Fatal("unexpected final echo bytes", n, err)
	}
	slices.Sort(samples)
	t.Logf("connector_udp_competition bytes=%d elapsed=%s mbits_per_second=%.3f echoes=%d p50=%s p95=%s p99=%s",
		verified, elapsed, float64(verified)*8/elapsed.Seconds()/1e6, len(samples),
		exactLatencyPercentile(samples, 50), exactLatencyPercentile(samples, 95), exactLatencyPercentile(samples, 99))
	return len(samples)
}
