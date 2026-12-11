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
		request.Header.Set("Tnl-Access-Path", "public")
		at := time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
		request.Header.Set("Tnl-To-Publisher-Delivery", "relay")
		request.Header.Set("Tnl-To-Publisher-Delivery-Observed-At", at)
		request.Header.Set("Tnl-To-Publisher-Relay-Region", "aws:us-west-1")
		request.Header.Set("Tnl-To-Publisher-Publisher-Connection-Id", "connection")
		request.Header.Set("Tnl-To-Publisher-Publisher-Connection-Slot", "1")
		request.Header.Set("Tnl-To-Publisher-Publisher-Connection-Assignment-Revision", "17")
		request.Header.Set("Tnl-To-Publisher-Ingress-Relay-Rtt-Ms", "72.125")
		request.Header.Set("Tnl-To-Publisher-Ingress-Relay-Rtt-Observed-At", at)
		request.Header.Set("Tnl-To-Publisher-Relay-Publisher-Rtt-Ms", "4.5")
		request.Header.Set("Tnl-To-Publisher-Relay-Publisher-Rtt-Observed-At", at)
		request.Header.Set("Tnl-From-Publisher-Delivery", "direct")
		request.Header.Set("Tnl-From-Publisher-Delivery-Observed-At", at)
		request.Header.Set("Tnl-Publisher-Rtt-Ms", "28.750")
		request.Header.Set("Tnl-Publisher-Rtt-Observed-At", at)
		// context is deliberately different: the application consumes headers.
		request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{ToPublisher: observability.NetworkDirection{RelayRegion: "wrong"}}))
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
		if state.Challenge != challenge || state.NetworkPath == nil || state.NetworkPath.ToPublisher.RelayRegion != "aws:us-west-1" || state.NetworkPath.ToPublisher.ConnectionSlot != 1 || state.PublisherLabel != "aws:us-east-1" || len(state.PublisherConnections) != 2 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(state)
		}
		if state.NetworkPath.ToPublisher.IngressRelayRTTMillis != 72.125 || state.NetworkPath.PublisherRTTMillis != 28.75 || state.NetworkPath.ToPublisher.RelayPublisherRTTMillis != 4.5 || state.NetworkPath.FromPublisher.Delivery != "direct" {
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
				request.Header.Set("Tnl-Access-Path", "public")
				at := time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
				request.Header.Set("Tnl-To-Publisher-Delivery", "relay")
				request.Header.Set("Tnl-To-Publisher-Delivery-Observed-At", at)
				request.Header.Set("Tnl-To-Publisher-Ingress-Relay-Transport", "quic")
				request.Header.Set("Tnl-To-Publisher-Ingress-Relay-Rtt-Ms", sample)
				request.Header.Set("Tnl-To-Publisher-Ingress-Relay-Rtt-Observed-At", at)
				response := httptest.NewRecorder()
				app.ServeHTTP(response, request)
				if response.Code != http.StatusOK || (response.Header().Get("Connection") == "close") != (sample != "0.125") {
					t.Fatal("connection retirement did not follow observation freshness", response.Code, response.Header())
				}
			})
		}
	}
}

func TestDemoDirectionalHeadersKeepUnknownsUnknown(t *testing.T) {
	for _, access := range []string{"public", "connector"} {
		h := make(http.Header)
		h.Set("Tnl-Visitor-Connection-Id", "visitor")
		h.Set("Tnl-Access-Path", access)
		h.Set("Tnl-Relay-Region", "retired")
		h.Set("Tnl-Publisher-Transport", "quic")
		h.Set("Tnl-Publisher-Rtt-Ms", "99")
		h.Set("Tnl-To-Publisher-Delivery", "direct")
		h.Set("Tnl-To-Publisher-Delivery-Observed-At", time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano))
		h.Set("Tnl-To-Publisher-Relay-Region", "not-selected")
		h.Set("Tnl-From-Publisher-Delivery", "relay")
		h.Set("Tnl-From-Publisher-Delivery-Observed-At", time.Now().Add(-2*time.Minute).UTC().Format(time.RFC3339Nano))
		h.Set("Tnl-From-Publisher-Relay-Region", "stale")
		path := requestNetworkPath(h)
		if path == nil || path.AccessPath != access || path.ToPublisher.Delivery != "direct" || path.ToPublisher.RelayRegion != "" || path.FromPublisher.Delivery != "" || path.PublisherRTTMillis != 0 {
			t.Fatal("demo inferred an unobserved direction, relay, or RTT", path)
		}
	}
}
