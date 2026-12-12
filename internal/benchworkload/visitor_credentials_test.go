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

type credentialRecorder struct{ requests []*http.Request }

func (r *credentialRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, request)
	return &http.Response{StatusCode: http.StatusOK}, nil
}

func TestVisitorCredentialsStayOnTheirExactHTTPSOrigin(t *testing.T) {
	base := &credentialRecorder{}
	transport := visitorTokenTransport{base: base, tokens: map[string]string{"https://protected.test": "private-test-token"}}
	for _, address := range []string{"https://protected.test/bench", "https://direct.test/bench", "http://protected.test/bench", "https://protected.test:8443/bench"} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transport.RoundTrip(request); err != nil {
			t.Fatal(err)
		}
		if request.Header.Get("Tnl-Visitor-Token") != "" {
			t.Fatal("credential transport mutated the caller's request")
		}
	}
	for index, request := range base.requests {
		if (request.Header.Get("Tnl-Visitor-Token") != "") != (index == 0) {
			t.Fatalf("credential sent to the wrong origin: %s", request.URL)
		}
	}
}

func TestPreparedVisitorReusesVerifiedConnectionInFixedRateWorkers(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-TNL-Bench-Host", r.Host)
		_, _ = w.Write(Payload(32))
	}))
	server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		connections.Add(1)
		return ctx
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	visitor := Visitor{Roots: roots, PayloadBytes: 32}
	session, err := visitor.PrepareHTTP(t.Context(), []string{server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	prepared := session.Visitor()
	result, err := prepared.Run(t.Context(), VisitorConfig{Rate: 10, Workers: 1, QueueSlots: 1, Duration: 300 * time.Millisecond}, []string{server.URL})
	if err != nil || result.Err() != nil || result.Successes != 3 || connections.Load() != 1 {
		t.Fatalf("prepared session was not reused: %+v connections=%d error=%v", result, connections.Load(), err)
	}
}
