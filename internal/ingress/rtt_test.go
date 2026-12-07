package ingress

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func rttFixture(t *testing.T, ready func() bool) (*RTTHandler, string, *http.Client) {
	t.Helper()
	h, err := NewRTTHandler(t.Context(), RTTConfig{
		Hostname: "example.com", IngressID: "ingress-test", IngressRunID: "ir-test",
		Connections: 2, SourceConnections: 1, Ready: ready,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(h)
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	client := server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	client.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return h, "wss://example.com:" + port + RTTPath, client
}

func TestIngressRTTMeasuresAfterUpgradeAndCloses(t *testing.T) {
	h, endpoint, client := rttFixture(t, func() bool { return true })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pings := 0
	c, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{RTTProtocol},
		OnPingReceived: func(context.Context, []byte) bool { pings++; return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if c.Subprotocol() != RTTProtocol {
		t.Fatal("wrong protocol")
	}
	kind, data, err := c.Read(ctx)
	if err != nil || kind != websocket.MessageText {
		t.Fatal("no result", err)
	}
	var result struct {
		Schema       int       `json:"schema"`
		IngressID    string    `json:"ingress_id"`
		IngressRunID string    `json:"ingress_run_id"`
		Region       *string   `json:"region"`
		RTTMs        float64   `json:"rtt_ms"`
		MeasuredAt   time.Time `json:"measured_at"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if pings != 3 {
		t.Fatalf("measured %d probes, want three bounded samples", pings)
	}
	if result.Schema != 1 || result.IngressID != "ingress-test" || result.IngressRunID != "ir-test" ||
		result.Region != nil || result.RTTMs <= 0 || result.RTTMs > 2000 || time.Since(result.MeasuredAt) > time.Second {
		t.Fatalf("invalid result: %+v", result)
	}
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatal("measurement did not close normally", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if h.active != 0 || len(h.sources) != 0 {
		t.Fatal("measurement retained capacity")
	}
}

func TestIngressRTTDoesNotReportWithoutMatchingPongs(t *testing.T) {
	_, endpoint, client := rttFixture(t, func() bool { return true })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{RTTProtocol},
		OnPingReceived: func(context.Context, []byte) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if _, data, err := c.Read(ctx); err == nil {
		t.Fatalf("reported unmeasured RTT: %s", data)
	}
}

func TestIngressRTTCapacityAndCancellationAreIndependentOfVisitors(t *testing.T) {
	h, endpoint, client := rttFixture(t, func() bool { return true })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// without a reader, the first probe cannot receive a pong.
	first, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{RTTProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseNow()
	second, response, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{RTTProtocol}})
	if second != nil {
		second.CloseNow()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusTooManyRequests {
		t.Fatal("source limit not enforced", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := first.Read(ctx); err == nil {
		t.Fatal("close left measurement running")
	}
	if h.active != 0 || len(h.sources) != 0 {
		t.Fatal("close did not join probes")
	}
}

func TestIngressRTTRejectsUnknownProtocolAndUnavailableProcess(t *testing.T) {
	for _, ready := range []bool{false, true} {
		t.Run(map[bool]string{false: "unready", true: "protocol"}[ready], func(t *testing.T) {
			_, endpoint, client := rttFixture(t, func() bool { return ready })
			for _, suffix := range []string{"", "?extra=1", "/other"} {
				response, err := client.Get(strings.Replace(endpoint, "wss:", "https:", 1) + suffix)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode < 400 || response.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("accepted an invalid request")
				}
			}
			c, response, err := websocket.Dial(t.Context(), endpoint, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{RTTProtocol}})
			if c != nil {
				c.CloseNow()
			}
			if !ready && (err == nil || response.StatusCode != http.StatusServiceUnavailable) {
				t.Fatal("unready process accepted probes", err)
			}
		})
	}
}
