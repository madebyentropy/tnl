package httpstream

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/buildinfo"
	"github.com/madebyentropy/tnl/internal/observability"
)

func TestNetworkPathHeadersReplaceSpoofsBeforeProxying(t *testing.T) {
	for _, public := range []bool{false, true} {
		request := httptest.NewRequest(http.MethodPost, "http://local.test/", strings.NewReader("unchanged body"))
		for name := range reservedPathHeaders {
			request.Header[name] = []string{"forged", "duplicate"}
			request.Header.Set(name, "case variant")
		}
		request.Header["connection"] = []string{"keep-alive, tnl-relay-region, Tnl-To-Publisher-Delivery", "TNL-PUBLISHER-CONNECTION-SLOT, TNL-FROM-PUBLISHER-RELAY-ID"}
		request.Header.Set("Traceparent", "application trace")
		request.Header.Set("X-App", "unchanged")
		if public {
			request = request.WithContext(observability.WithNetworkPath(request.Context(), observability.NetworkPath{
				AccessPath: "public", IngressRegion: "aws:us-east-1", PublisherRTTMillis: 12.345, PublisherRTTObservedAt: time.Now(),
				ToPublisher: observability.NetworkDirection{
					Delivery: "relay", ObservedAt: time.Now(), RelayRegion: "aws:us-west-1",
					PublisherConnectionID: "publisher-connection", ConnectionSlot: 1, ConnectionAssignmentRevision: 17,
				},
			}))
		}
		NetworkPathHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "unchanged body" || r.Header.Get("Traceparent") != "application trace" || r.Header.Get("X-App") != "unchanged" {
				t.Fatal("application request changed", r.Header, err)
			}
			for name, values := range r.Header {
				if strings.Contains(strings.Join(values, ","), "forged") || strings.Contains(strings.Join(values, ","), "case variant") {
					t.Fatal("spoof survived", name, values)
				}
				if !public && reservedPathHeaders[strings.ToLower(name)] && !strings.EqualFold(name, "Tnl-Publisher-Version") && !strings.EqualFold(name, "Tnl-Publisher-Commit") {
					t.Fatal("connector retained public path", name)
				}
			}
			connection := strings.ToLower("Connection")
			if r.Header[connection][0] != "keep-alive" {
				t.Fatal(r.Header)
			}
			if public && (r.Header.Get("Tnl-To-Publisher-Relay-Region") != "aws:us-west-1" || r.Header.Get("Tnl-To-Publisher-Publisher-Connection-Slot") != "1" || r.Header.Get("Tnl-To-Publisher-Publisher-Connection-Assignment-Revision") != "17" || r.Header.Get("Tnl-Publisher-Rtt-Ms") != "12.345" || r.Header.Get("Tnl-To-Publisher-Ingress-Relay-Rtt-Ms") != "") {
				t.Fatal(r.Header)
			}
			for _, name := range []string{"Tnl-Relay-Region", "Tnl-Publisher-Connection-Slot", "Tnl-Publisher-Transport"} {
				if r.Header.Get(name) != "" {
					t.Fatal("retired header survived", name, r.Header)
				}
			}
			if r.Header.Get("Tnl-Publisher-Version") != buildinfo.Version {
				t.Fatal("request lacks publisher version", r.Header)
			}
		})).ServeHTTP(httptest.NewRecorder(), request)
	}
}

func TestNetworkPathTrailersCannotRestoreSpoofs(t *testing.T) {
	for _, declared := range []string{"Trailer: Tnl-Relay-Region, Tnl-To-Publisher-Delivery, Tnl-From-Publisher-Relay-Id, X-App\r\n", ""} {
		request, err := http.ReadRequest(bufio.NewReader(strings.NewReader("POST / HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\n" + declared + "\r\n4\r\nbody\r\n0\r\nTnl-Relay-Region: forged\r\nTnl-To-Publisher-Delivery: forged\r\nTnl-From-Publisher-Relay-Id: forged\r\nX-App: kept\r\n\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		NetworkPathHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			if err != nil || r.Trailer.Get("Tnl-Relay-Region") != "" || r.Trailer.Get("Tnl-To-Publisher-Delivery") != "" || r.Trailer.Get("Tnl-From-Publisher-Relay-Id") != "" || r.Trailer.Get("X-App") != "kept" {
				t.Fatal(r.Trailer, err)
			}
		})).ServeHTTP(httptest.NewRecorder(), request)
	}
}
