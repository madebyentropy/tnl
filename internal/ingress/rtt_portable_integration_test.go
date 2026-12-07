package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

func TestIntegrationIngressRTTBrowserAndWorker(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	const run = "ir_aaaaaaaaaaaaaaaaaaaaaa"
	handler, err := NewRTTHandler(t.Context(), RTTConfig{Hostname: "localhost", IngressID: "ingress-fixture",
		IngressRunID: run, Region: "aws:us-west-1", Connections: 4, SourceConnections: 4, Ready: func() bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := handler.Close(); err != nil {
			t.Error(err)
		}
	})
	var origin string
	var discoveries, probes atomic.Int32
	var cancelMode atomic.Bool
	var invalidMode atomic.Bool
	started := make(chan struct{}, 1)
	finished := make(chan struct{}, 18)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /fixture/cancel", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		cancelMode.Store(true)
	})
	mux.HandleFunc("GET /fixture/normal", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		cancelMode.Store(false)
		invalidMode.Store(false)
	})
	mux.HandleFunc("GET /fixture/invalid", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		invalidMode.Store(true)
	})
	mux.HandleFunc("GET /fixture/started", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		select {
		case <-started:
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("GET /v1/discovery", func(w http.ResponseWriter, _ *http.Request) {
		discoveries.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ingress_entrypoints": []map[string]any{{"url": origin, "region": nil}}})
	})
	mux.Handle(RTTPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		defer func() { finished <- struct{}{} }()
		if cancelMode.Load() || invalidMode.Load() {
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{RTTProtocol}, InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer c.CloseNow()
			closed := c.CloseRead(r.Context())
			if invalidMode.Load() {
				_ = c.Write(closed, websocket.MessageText, []byte(`{"schema":1,"rtt_ms":0}`))
			} else {
				started <- struct{}{}
			}
			<-closed.Done()
			return
		}
		handler.ServeHTTP(w, r)
	}))
	server := httptest.NewUnstartedServer(mux)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	origin = "https://localhost:" + port
	certificate := visitorfixture.Certificate(t, "localhost")
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	result, err := tnl.Ingress(t.Context(), tnl.IngressOptions{ControlURL: origin, HTTPClient: server.Client()})
	if err != nil || result.URL != origin || result.IngressRunID != run || result.RTTMs <= 0 {
		t.Fatal("Go ingress measurement", result, err)
	}
	cancelMode.Store(true)
	cancelCtx, stop := context.WithCancel(t.Context())
	canceled := make(chan error, 1)
	go func() {
		_, err := tnl.Ingress(cancelCtx, tnl.IngressOptions{ControlURL: origin, HTTPClient: server.Client()})
		canceled <- err
	}()
	select {
	case <-started:
	case <-t.Context().Done():
		t.Fatal("Go probe did not start")
	}
	stop()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatal("Go cancellation", err)
	}
	cancelMode.Store(false)
	invalidMode.Store(true)
	if _, err := tnl.Ingress(t.Context(), tnl.IngressOptions{ControlURL: origin, HTTPClient: server.Client()}); !errors.Is(err, tnl.ErrIngressUnavailable) {
		t.Fatal("Go accepted invalid measurement", err)
	}
	invalidMode.Store(false)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(publicKey)
	input, err := json.Marshal(map[string]any{
		"origin": origin, "address": server.Listener.Addr().String(), "directory": t.TempDir(),
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"spki":        base64.StdEncoding.EncodeToString(digest[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "node", "../../scripts/test/ingress-rtt.ts")
	command.Stdin = bytes.NewReader(input)
	if output, err := command.CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != "ok" {
		t.Fatalf("SDK ingress measurement: %v\n%s", err, output)
	}
	for range 18 {
		select {
		case <-finished:
		case <-ctx.Done():
			t.Fatal("SDK retained measurement connection", ctx.Err())
		}
	}
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
	if discoveries.Load() != 18 || probes.Load() != 18 {
		t.Fatal("runtimes did not each complete the three measurement cases", discoveries.Load(), probes.Load())
	}
	if handler.active != 0 || len(handler.sources) != 0 {
		t.Fatal("portable clients retained measurement connections")
	}
}
