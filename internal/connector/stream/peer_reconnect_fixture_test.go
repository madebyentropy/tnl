package stream

import (
	"bufio"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
)

func waitConnectorReconnect(t *testing.T, p *connectorConnection, failure string, timeout time.Duration, ready func() bool) {
	t.Helper()
	ctx, stop := context.WithTimeout(p.ctx, timeout)
	defer stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-ctx.Done():
			t.Fatal(failure, context.Cause(ctx))
		case <-ticker.C:
		}
	}
}

func (f *connectorFixture) exchangeOnSoleConnectorLeg(t *testing.T, p *connectorConnection, repaired int, exchange func()) {
	t.Helper()
	if !p.config.Connectivity.DisableDirect {
		t.Fatal("sole relay proof requires direct delivery disabled")
	}
	sibling := 1 - repaired
	p.mu.Lock()
	pairID, blocked := p.pair.PairId, p.paths[sibling].leg
	p.mu.Unlock()
	f.mu.Lock()
	remote := f.peers[pairID].packets
	f.failed[sibling] = true
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.failed[sibling] = false; f.mu.Unlock() }()
	// close the original sibling and reject replacement hellos. both peer
	// endpoints must observe only the repaired path before application traffic.
	if err := blocked.session.Close(); err != nil {
		t.Fatal(err)
	}
	waitConnectorReconnect(t, p, "repaired leg did not become the sole bidirectional path", 4*time.Second, func() bool {
		return !p.endpoint.PathHealthy(sibling) && !remote.PathHealthy(sibling) &&
			p.endpoint.PathHealthy(repaired) && remote.PathHealthy(repaired)
	})
	exchange()
	f.mu.Lock()
	f.failed[sibling] = false
	f.mu.Unlock()
	waitConnectorReconnect(t, p, "isolated sibling did not recover", 4*time.Second, func() bool {
		p.mu.Lock()
		replaced := p.paths[sibling].leg != blocked
		p.mu.Unlock()
		return replaced && p.endpoint.PathHealthy(sibling) && remote.PathHealthy(sibling)
	})
}

type connectorReconnectTarget struct {
	listener *transporttest.Listener
	mu       sync.Mutex
	sockets  []net.Conn
	lines    map[string][]int
}

func newConnectorReconnectTarget(t *testing.T) *connectorReconnectTarget {
	t.Helper()
	listener := transporttest.Listen(12003)
	target := &connectorReconnectTarget{listener: listener, lines: make(map[string][]int)}
	accepted := make(chan struct{})
	var workers sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		<-accepted
		target.mu.Lock()
		for _, socket := range target.sockets {
			_ = socket.Close()
		}
		target.mu.Unlock()
		workers.Wait()
	})
	go func() {
		defer close(accepted)
		for {
			socket, err := listener.Accept()
			if err != nil {
				return
			}
			target.mu.Lock()
			id := len(target.sockets)
			target.sockets = append(target.sockets, socket)
			target.mu.Unlock()
			workers.Go(func() {
				defer socket.Close()
				reader := bufio.NewReader(socket)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					target.mu.Lock()
					target.lines[line] = append(target.lines[line], id)
					target.mu.Unlock()
					if _, err := io.WriteString(socket, line); err != nil {
						return
					}
				}
			})
		}
	}()
	return target
}

func (f *connectorReconnectTarget) opened() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.sockets))
}

func (f *connectorReconnectTarget) assertTranscript(t *testing.T, messages ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	socket := -1
	for _, message := range messages {
		seen := f.lines[message]
		if len(seen) != 1 {
			t.Fatalf("target received %q %d times", message, len(seen))
		}
		if socket == -1 {
			socket = seen[0]
		} else if seen[0] != socket {
			t.Fatal("recovery moved application bytes to another target socket")
		}
	}
	if len(f.lines) != len(messages) {
		t.Fatal("target received unexpected application bytes")
	}
}
