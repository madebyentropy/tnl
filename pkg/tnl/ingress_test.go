package tnl

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	"github.com/madebyentropy/tnl/pkg/protocol/ingressv1"
)

func ingressFixture(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{visitorfixture.Certificate(t, "localhost")}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return server, "https://localhost:" + port
}

func TestIngressWireFixture(t *testing.T) {
	data, err := os.ReadFile("../protocol/ingressv1/testdata/measurement.json")
	if err != nil {
		t.Fatal(err)
	}
	var result ingressv1.Measurement
	if json.Unmarshal(data, &result) != nil || !result.Valid(result.MeasuredAt) {
		t.Fatal("invalid shared measurement")
	}
	result.RTTMs = 0
	if result.Valid(result.MeasuredAt) {
		t.Fatal("zero RTT was accepted")
	}
}

func TestIngressResultAndCallerCancellation(t *testing.T) {
	var origin string
	entered := make(chan struct{}, 1)
	server, endpoint := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/discovery" {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Error("ambient credentials")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ingress_entrypoints": []any{map[string]any{"url": origin, "region": nil}}})
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ingressv1.Subprotocol}})
		if err != nil {
			t.Error(err)
			return
		}
		defer c.CloseNow()
		ctx := c.CloseRead(r.Context())
		select {
		case entered <- struct{}{}:
		default:
		}
		for range 3 {
			if c.Ping(ctx) != nil {
				return
			}
		}
		data, _ := json.Marshal(ingressv1.Measurement{Schema: 1, IngressID: "fixture", IngressRunID: "ir_aaaaaaaaaaaaaaaaaaaaaa", RTTMs: 12, MeasuredAt: time.Now().UTC()})
		_ = c.Write(ctx, websocket.MessageText, data)
		_ = c.Close(websocket.StatusNormalClosure, "")
	}))
	origin = endpoint
	result, err := Ingress(t.Context(), IngressOptions{ControlURL: origin, HTTPClient: server.Client()})
	if err != nil || result.URL != origin || result.RTTMs != 12 {
		t.Fatal(result, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Ingress(ctx, IngressOptions{ControlURL: origin, HTTPClient: server.Client()}); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
}

func TestIngressInvalidDiscoveryAndRedirect(t *testing.T) {
	for _, body := range []string{
		`{"ingress_entrypoints":[{"url":"https://localhost:0","region":null}]}`,
		`{"ingress_entrypoints":[{"url":"https://localhost"}]}`,
		`{"ingress_entrypoints":[{"url":"https://localhost","region":true}]}`,
		`{"regional_relays":[]}`,
	} {
		t.Run(body, func(t *testing.T) {
			server, origin := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			_, err := Ingress(t.Context(), IngressOptions{ControlURL: origin, HTTPClient: server.Client()})
			if !errors.Is(err, ErrIngressUnavailable) {
				t.Fatal(err)
			}
		})
	}
	server, origin := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/discovery" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/another", http.StatusFound)
	}))
	_, err := Ingress(t.Context(), IngressOptions{ControlURL: origin, HTTPClient: server.Client()})
	if !errors.Is(err, ErrIngressUnavailable) {
		t.Fatal(err)
	}
}

func TestIngressQueuedOriginAfterStalledProbes(t *testing.T) {
	synctest.Test(t, testIngressQueuedOrigin)
}

func testIngressQueuedOrigin(t *testing.T) {
	var started atomic.Int32
	var origins []string
	mux := http.NewServeMux()
	for index := range 5 {
		host := fmt.Sprintf("ingress-%d.example.test", index)
		origins = append(origins, "https://"+host)
		mux.HandleFunc(host+ingressv1.Path, func(w http.ResponseWriter, r *http.Request) {
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ingressv1.Subprotocol}})
			if err != nil {
				return
			}
			started.Add(1)
			defer c.CloseNow()
			closed := c.CloseRead(r.Context())
			if index == 4 {
				data, _ := json.Marshal(ingressv1.Measurement{Schema: 1, IngressID: "queued",
					IngressRunID: "ir_aaaaaaaaaaaaaaaaaaaaaa", RTTMs: 12, MeasuredAt: time.Now().UTC()})
				_ = c.Write(closed, websocket.MessageText, data)
			}
			<-closed.Done()
		})
	}
	mux.HandleFunc("control.example.test/v1/discovery", func(w http.ResponseWriter, _ *http.Request) {
		entries := make([]map[string]any, 0, len(origins))
		for _, url := range origins {
			entries = append(entries, map[string]any{"url": url, "region": nil})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ingress_entrypoints": entries})
	})
	client := transporttest.HTTPS(t, mux, visitorfixture.Certificate(t, "*.example.test"))
	result, err := Ingress(t.Context(), IngressOptions{ControlURL: "https://control.example.test", HTTPClient: client})
	if err != nil || result.URL != origins[4] {
		t.Fatal("healthy queued ingress was skipped", result, err)
	}
	if started.Load() != 5 {
		t.Fatal("did not visit each candidate", started.Load())
	}
}

func TestIngressResultDoesNotWaitForPeerCloseHandshake(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	server, origin := ingressFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ingressv1.Subprotocol}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		data, _ := json.Marshal(ingressv1.Measurement{Schema: 1, IngressID: "fixture",
			IngressRunID: "ir_aaaaaaaaaaaaaaaaaaaaaa", RTTMs: 12, MeasuredAt: time.Now().UTC()})
		_ = c.Write(r.Context(), websocket.MessageText, data)
		<-release
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := time.Now()
	result, err := probeIngress(ctx, server.Client(), origin)
	if err != nil || result.RTTMs != 12 || time.Since(start) > 2*time.Second {
		t.Fatal("probe waited for an unresponsive peer", result, err, time.Since(start))
	}
}

type ingressRoundTrip func(*http.Request) (*http.Response, error)

func (f ingressRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type ingressDiscoveryBody struct {
	context.Context
	closed bool
}

func (b *ingressDiscoveryBody) Read([]byte) (int, error) {
	<-b.Done()
	return 0, b.Err()
}

func (b *ingressDiscoveryBody) Close() error {
	b.closed = true
	return io.ErrUnexpectedEOF
}

func TestIngressCancellationRetainsDiscoveryCleanupFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	body := &ingressDiscoveryBody{Context: ctx}
	client := &http.Client{Transport: ingressRoundTrip(func(*http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	_, err := Ingress(ctx, IngressOptions{HTTPClient: client})
	if !body.closed || !errors.Is(err, context.Canceled) || !errors.Is(err, ErrIngressCleanup) {
		t.Fatal("lost cancellation or cleanup failure", err)
	}
}
