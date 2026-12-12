package httpstream

import (
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

func TestNetworkPathHTTPConformance(t *testing.T) {
	wire, err := os.ReadFile("testdata/network-path-http.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Now   time.Time `json:"now"`
		Cases []struct {
			Name    string                     `json:"name"`
			Headers map[string]string          `json:"headers"`
			Want    *observability.NetworkPath `json:"want"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(wire, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Now.IsZero() || len(fixture.Cases) == 0 {
		t.Fatal("missing fixed-clock conformance cases")
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			headers := make(http.Header)
			for name, value := range test.Headers {
				headers.Set(name, value)
			}
			got := DecodeNetworkPathHeaders(headers, fixture.Now)
			if !reflect.DeepEqual(got, test.Want) {
				t.Fatalf("decoded = %+v, want %+v", got, test.Want)
			}
			if got == nil {
				return
			}
			encoded := EncodeNetworkPathHeaders(*got, fixture.Now)
			if roundtrip := DecodeNetworkPathHeaders(encoded, fixture.Now); !reflect.DeepEqual(roundtrip, test.Want) {
				t.Fatalf("encoded semantic roundtrip = %+v, want %+v", roundtrip, test.Want)
			}
			for name := range encoded {
				if !reservedPathHeaders[strings.ToLower(name)] {
					t.Fatal("emitted diagnostic lacks spoof protection", name)
				}
			}
		})
	}
}

func TestNetworkPathHTTPBindingSlots(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for slot := range 256 {
		t.Run(strconv.Itoa(slot), func(t *testing.T) {
			direction := observability.NetworkDirection{Delivery: "relay", ObservedAt: now,
				PublisherConnectionID: "connection", ConnectionSlot: uint8(slot), ConnectionAssignmentRevision: 17,
				RelayRegion: "aws:us-west-1", RelayPublisherRTTMillis: 7.25, RelayPublisherRTTObservedAt: now}
			path := observability.NetworkPath{Version: 2, AccessPath: "public", VisitorConnectionID: "visitor",
				ToPublisher: direction, FromPublisher: direction}
			headers := EncodeNetworkPathHeaders(path, now)
			for _, prefix := range []string{"Tnl-To-Publisher-", "Tnl-From-Publisher-"} {
				if (headers.Get(prefix+pathRevisionField) == "17") != (slot <= 1) ||
					(headers.Get(prefix+pathSlotField) != "") != (slot <= 1) {
					t.Fatal("invalid slot was encoded as a binding", headers)
				}
				// also exercise a diagnostic authored by another implementation.
				headers.Set(prefix+pathSlotField, strconv.Itoa(slot))
				headers.Set(prefix+pathRevisionField, "17")
			}
			decoded := DecodeNetworkPathHeaders(headers, now)
			for _, d := range []observability.NetworkDirection{decoded.ToPublisher, decoded.FromPublisher} {
				if (d.ConnectionAssignmentRevision == 17) != (slot <= 1) {
					t.Fatal("invalid slot was decoded as a binding", d)
				}
				if d.Delivery != "relay" || d.PublisherConnectionID != "connection" || d.RelayRegion != "aws:us-west-1" || d.RelayPublisherRTTMillis != 7.25 {
					t.Fatal("invalid binding erased independent observations", d)
				}
			}
		})
	}
}
