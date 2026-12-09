package demo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

func TestDemoReadsHeadersAndEchoesBoundedChallenge(t *testing.T) {
	demo := New(Options{Label: "aws:us-east-1"})
	demo.SetPublicURL("https://demo.test")
	demo.SetConnections([2]bool{true, true}, time.Now(), time.Now().Add(time.Minute))
	for _, challenge := range []string{"nonce-._~42", strings.Repeat("a", 128), "", "bad%0Avalue", strings.Repeat("a", 129), "one&challenge=two"} {
		request := httptest.NewRequest(http.MethodPost, "http://local.test/ping?challenge="+challenge, nil)
		request.Header.Set("Tnl-Visitor-Connection-Id", "vc-real")
		request.Header.Set("Tnl-Relay-Region", "aws:us-west-1")
		request.Header.Set("Tnl-Publisher-Connection-Slot", "1")
		request.Header.Set("Tnl-Ingress-Relay-Rtt-Ms", "72.125")
		request.Header.Set("Tnl-Publisher-Rtt-Ms", "28.750")
		// context is deliberately different: the application consumes headers.
		request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{RelayRegion: "wrong"}))
		response := httptest.NewRecorder()
		demo.ServeHTTP(response, request)
		if !validChallenge(challenge) {
			if response.Code != 400 {
				t.Fatal(challenge, response.Code)
			}
			continue
		}
		var state State
		if err := json.Unmarshal(response.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
		if state.Challenge != challenge || state.NetworkPath == nil || state.NetworkPath.RelayRegion != "aws:us-west-1" || state.NetworkPath.ConnectionSlot != 1 || state.PublisherLabel != "aws:us-east-1" || len(state.PublisherConnections) != 2 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(state)
		}
		if state.NetworkPath.IngressRelayRTTMillis != 72.125 || state.NetworkPath.PublisherRTTMillis != 28.75 {
			t.Fatal("demo did not read the forwarded RTT headers", state.NetworkPath)
		}
	}
	demo.SetConnections([2]bool{true, true}, time.Now().Add(-time.Hour), time.Now().Add(-time.Minute))
	response := httptest.NewRecorder()
	demo.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/state", nil))
	var state State
	_ = json.Unmarshal(response.Body.Bytes(), &state)
	if state.NetworkPath != nil || state.Challenge != "" || state.PublisherConnections[0].State != "unknown" {
		t.Fatal(state)
	}
	demo.ResetActivity()
	if demo.state.RequestCount != 0 || demo.state.GeneratedAt != "" || demo.state.PublicURL != "https://demo.test" {
		t.Fatal(demo.state)
	}
}

func TestDemoReusesFreshPathsAndRetiresUnavailableObservations(t *testing.T) {
	for _, path := range []string{"/state", "/ping"} {
		for _, sample := range []string{"0.125", "", "0", "-1", "NaN"} {
			t.Run(path+"/"+sample, func(t *testing.T) {
				app := New(Options{})
				app.SetPublicURL("https://demo.test")
				method := http.MethodGet
				if path == "/ping" {
					method = http.MethodPost
				}
				request := httptest.NewRequest(method, path, nil)
				request.Header.Set("Tnl-Visitor-Connection-Id", "vc-real")
				request.Header.Set("Tnl-Ingress-Relay-Transport", "quic")
				request.Header.Set("Tnl-Ingress-Relay-Rtt-Ms", sample)
				response := httptest.NewRecorder()
				app.ServeHTTP(response, request)
				if response.Code != http.StatusOK || (response.Header().Get("Connection") == "close") != (sample != "0.125") {
					t.Fatal("connection retirement did not follow observation freshness", response.Code, response.Header())
				}
			})
		}
	}
}
