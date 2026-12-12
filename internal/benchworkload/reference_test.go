package benchworkload

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestReferenceHTTPSessionReusesVerifiedConnections(t *testing.T) {
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(Origin(1024))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	visitor := Visitor{Roots: roots, PayloadBytes: 1024}
	session, err := visitor.PrepareHTTP(t.Context(), []string{server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for range 3 {
		if result := session.Request(t.Context(), server.URL, time.Now()); result.Error != "" {
			t.Fatal(result.Error)
		}
	}
	if connections.Load() != 1 {
		t.Fatal("warm HTTP measurements opened another visitor connection")
	}
	for _, direction := range []string{"upload", "download"} {
		elapsed, err := session.Transfer(t.Context(), server.URL, direction, 1<<20)
		if err != nil || elapsed <= 0 {
			t.Fatalf("%s transfer: %s %v", direction, elapsed, err)
		}
	}
	if connections.Load() != 1 {
		t.Fatal("prepared transfers reopened the visitor connection")
	}
	for range 2 {
		if result := visitor.Request(t.Context(), server.URL, time.Now()); result.Error != "" {
			t.Fatal(result.Error)
		}
	}
	if connections.Load() != 3 {
		t.Fatal("new-connection measurements reused visitor connections")
	}
}

func TestReferenceTransfersRejectCorruptOrUnboundedWork(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-TNL-Bench-Host", r.Host)
		_, _ = w.Write(make([]byte, 1024))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	session, err := (Visitor{Roots: roots}).PrepareHTTP(t.Context(), []string{server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, size := range []int64{-1, 0, maximumTransferBytes + 1, 1024} {
		if _, err := session.Transfer(context.Background(), server.URL, "download", size); err == nil {
			t.Fatal("invalid or corrupt transfer was accepted", size)
		}
	}
}
