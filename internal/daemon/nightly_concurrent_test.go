package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// one TCP service keeps all three streams on the same publisher and connector.
// only the local target distinguishes PostgreSQL startup, GET and bulk records.
func startSharedNATTarget(t *testing.T, ctx context.Context, postgres string) string {
	upgrade := newPublicUpgradeTarget(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	var seen sync.Map
	workers.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				reader := bufio.NewReader(conn)
				first, err := reader.Peek(1)
				if err != nil {
					return
				}
				if _, loaded := seen.LoadOrStore(first[0], true); loaded {
					t.Error("application reopened a target socket")
					return
				}
				var target string
				switch first[0] {
				case 'B':
					_, _ = io.Copy(conn, reader)
					return
				case 'G':
					target = upgrade.address()
				case 0:
					target = postgres
				default:
					t.Error("unexpected application prefix")
					return
				}
				backend, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", target)
				if err != nil {
					t.Error(err)
					return
				}
				defer backend.Close()
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(conn, backend)
					_ = conn.Close()
				}()
				_, _ = io.Copy(backend, reader)
				_ = backend.Close()
				<-done
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		workers.Wait()
		if upgrade.requests.Load() != 1 {
			t.Error("expected exactly one upgrade")
		}
	})
	return listener.Addr().String()
}

type workloadProgress struct {
	Exchanges    int
	Bytes        int64
	LongestReply time.Duration
	LastReply    time.Time
}

func (p *workloadProgress) record(start time.Time, size int) {
	p.Exchanges++
	p.Bytes += int64(size)
	p.LastReply = time.Now()
	p.LongestReply = max(p.LongestReply, p.LastReply.Sub(start))
}

type retainedWorkload struct {
	mu       sync.Mutex
	progress workloadProgress
	err      error
	stop     func()
}

func (w *retainedWorkload) snapshot(t *testing.T) workloadProgress {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		t.Fatal(w.err)
	}
	return w.progress
}

func startRetainedWorkload(t *testing.T, ctx context.Context, address string, bulk bool) *retainedWorkload {
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	period, size := 100*time.Millisecond, 64
	if bulk {
		period, size = 20*time.Millisecond, 32<<10
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, "GET /0 HTTP/1.1\r\nHost: local.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
			_ = conn.Close()
			t.Fatal("upgrade failed", err)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	w := &retainedWorkload{stop: func() { cancel(); <-done }}
	go func() {
		defer close(done)
		defer conn.Close()
		tick := time.NewTicker(period)
		defer tick.Stop()
		message, reply := make([]byte, size), make([]byte, size)
		for seq := uint64(1); ; seq++ {
			if bulk {
				message[0] = 'B'
				for i := 1; i+8 <= size; i += 8 {
					binary.BigEndian.PutUint64(message[i:], seq*uint64(size)+uint64(i))
				}
			} else {
				message = fmt.Appendf(message[:0], "interactive-%020d\n", seq)
				reply = reply[:len(message)]
			}
			start := time.Now()
			_ = conn.SetDeadline(start.Add(15 * time.Second))
			_, err := conn.Write(message)
			if err == nil {
				_, err = io.ReadFull(reader, reply)
			}
			w.mu.Lock()
			if err != nil || !bytes.Equal(message, reply) {
				w.err = fmt.Errorf("retained bulk=%t sequence=%d: match=%t error=%v", bulk, seq, bytes.Equal(message, reply), err)
				w.mu.Unlock()
				return
			}
			w.progress.record(start, len(reply))
			w.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return w
}

func runConcurrentNAT(t *testing.T, ctx context.Context, scenario connectorNATScenario, address string, n *connectorNATNetwork, recorded *rebindingControl) {
	probe, closePostgres := openConnectorNATPostgres(t, ctx, address)
	defer closePostgres()
	interactive := startRetainedWorkload(t, ctx, address, false)
	defer interactive.stop()
	bulk := startRetainedWorkload(t, ctx, address, true)
	defer bulk.stop()
	active := map[string]*retainedWorkload{"http": interactive, "bulk": bulk}
	var postgres workloadProgress
	check := func() {
		start := time.Now()
		probe.check(t, ctx)
		// the probe allocates its row number before sending the insert.
		// only a verified reply counts, including outside the timed windows.
		postgres.record(start, 0)
		for _, w := range active {
			w.snapshot(t)
		}
	}
	window := func(name string, duration time.Duration) {
		t.Helper()
		before := make(map[string]workloadProgress)
		for key, w := range active {
			before[key] = w.snapshot(t)
		}
		defer func() {
			last := &n.timeline[len(n.timeline)-1]
			last.Workloads = map[string]workloadProgress{"postgres": postgres}
			for key, w := range active {
				w.mu.Lock()
				got := w.progress
				w.mu.Unlock()
				last.Workloads[key] = got
				if got.Exchanges <= before[key].Exchanges {
					t.Errorf("%s stalled throughout %s", key, name)
				}
			}
			connectorNATWrite(t, "timeline.json", n.timeline)
		}()
		n.progress(t, ctx, name, duration, check)
	}
	window("startup-block", 2*time.Second)
	// start with both relays carrying the original sessions. prove both
	// relay addresses used the new uplink before isolating either.
	handoff := 6 * time.Second
	if scenario.Name == "nightly-concurrent-rebind" {
		// a public address change also needs a fresh delivery authorization.
		handoff = 18 * time.Second
	}
	for _, action := range []string{"uplink-away", "uplink-home"} {
		var before int64
		if recorded != nil {
			before = recorded.activated.Load()
		}
		n.apply(t, ctx, action)
		window(action, handoff)
		n.apply(t, ctx, action+"-check")
		if recorded != nil && recorded.activated.Load() <= before {
			t.Fatal("source change did not activate a new binding", action)
		}
	}
	direct := func() {
		n.apply(t, ctx, "relay-restore")
		connectorNATRestoreDirect(t, ctx, scenario, n, check)
		connectorNATDirectOnly(t, ctx, scenario, n, check)
	}
	direct()
	// fail the direct path and relay B during the transfer. direct recovery
	// alone doesn't prove B has repaired, so leave A available on the next cut.
	before := n.faultDrops(t, ctx)
	n.apply(t, ctx, "relay-a-only")
	window("relay-a-only", 6*time.Second)
	if n.faultDrops(t, ctx) <= before {
		t.Fatal("relay B saw no traffic during the bulk transfer")
	}
	connectorNATWaitPath(t, ctx, false, check)
	direct()
	n.apply(t, ctx, "limit-upload")
	window("limit-upload", 10*time.Second)
	n.apply(t, ctx, "check-limit-upload")
	n.apply(t, ctx, "quality-clear")
	window("clear-upload", 3*time.Second)
	connectorNATWaitPath(t, ctx, true, check)
	n.apply(t, ctx, "startup-block")
	bulk.stop()
	bulk.snapshot(t)
	delete(active, "bulk")
	window("close-bulk-during-fallback", 6*time.Second)
	connectorNATWaitPath(t, ctx, false, check)
	direct()
	window("recovered", 3*time.Second)
	interactive.stop()
	interactive.snapshot(t)
	probe.commit(t, ctx)
}
