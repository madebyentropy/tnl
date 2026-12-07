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
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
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
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/discovery", func(w http.ResponseWriter, _ *http.Request) {
		discoveries.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ingress_entrypoints": []map[string]any{{"url": origin, "region": nil}}})
	})
	mux.Handle(RTTPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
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
		t.Fatalf("browser/Worker ingress measurement: %v\n%s", err, output)
	}
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
	if discoveries.Load() != 2 || probes.Load() != 2 {
		t.Fatal("runtimes did not each discover and probe once", discoveries.Load(), probes.Load())
	}
	if handler.active != 0 || len(handler.sources) != 0 {
		t.Fatal("portable clients retained measurement connections")
	}
}
