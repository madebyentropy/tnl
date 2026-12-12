package httpstream_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/httpstream"
)

func TestTargetPoolConcurrentUpgradesDoNotFailWaitingRequests(t *testing.T) {
	const count = 96
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	requests := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(buffered, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if err := buffered.Flush(); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(conn, buffered)
	}))
	defer server.Close()
	pool, err := httpstream.NewTargetTransport(ctx, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}, count)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	}()
	type result struct {
		response *http.Response
		err      error
	}
	results := make(chan result, count)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for index := range count {
		workers.Go(func() {
			<-start
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/%d", server.URL, index), nil)
			request.Header.Set("Connection", "Upgrade")
			request.Header.Set("Upgrade", "websocket")
			response, err := pool.RoundTrip(request)
			results <- result{response, err}
		})
	}
	close(start)
	workers.Wait()
	for range count {
		result := <-results
		if result.err != nil {
			t.Error("waiting request inherited a sibling's upgraded socket", result.err)
			continue
		}
		if result.response.StatusCode != http.StatusSwitchingProtocols {
			t.Error("target did not upgrade", result.response.StatusCode)
		}
		body, ok := result.response.Body.(io.ReadWriteCloser)
		if !ok {
			t.Error("upgrade lost its write direction")
		} else {
			message := result.response.Request.URL.Path
			if _, err := io.WriteString(body, message); err != nil {
				t.Error(err)
			}
			echo := make([]byte, len(message))
			if _, err := io.ReadFull(body, echo); err != nil || string(echo) != message {
				t.Error("original target socket lost its bytes", err)
			}
		}
		_ = result.response.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	for index := range count {
		if got := requests[fmt.Sprintf("/%d", index)]; got != 1 {
			t.Errorf("request %d reached the target %d times; want exactly once", index, got)
		}
	}
}

func TestTargetPoolReleasesClosedUpgradeWithoutReplayingIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/upgrade" {
			_, _ = io.WriteString(w, "later request")
			return
		}
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(buffered, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if err := buffered.Flush(); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(conn, buffered)
	}))
	defer server.Close()
	pool, err := httpstream.NewTargetTransport(ctx, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	}()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/upgrade", nil)
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	response, err := pool.RoundTrip(request)
	if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal("target upgrade failed", err)
	}
	body, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("pooled upgrade lost its write direction")
	}
	if _, err := io.WriteString(body, "echo"); err != nil {
		t.Fatal(err)
	}
	var echoed [4]byte
	if _, err := io.ReadFull(body, echoed[:]); err != nil || string(echoed[:]) != "echo" {
		t.Fatal("target upgrade did not preserve its bidirectional bytes", err)
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	if err := body.Close(); err != nil {
		t.Fatal("upgrade close was not idempotent", err)
	}
	request, _ = http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/later", nil)
	response, err = pool.RoundTrip(request)
	if err != nil {
		t.Fatal("closed upgrade retained the pool's only target slot", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || string(data) != "later request" {
		t.Fatal("independent request did not use the retired upgrade's capacity", err)
	}
}
