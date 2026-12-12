package observability

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNetworkPathDirectionalJSON(t *testing.T) {
	at := time.Date(2026, 12, 10, 12, 0, 0, 123, time.UTC)
	path := NetworkPath{
		Version: 2, AccessPath: "connector", ServiceID: "service", ServiceRunID: "run", VisitorConnectionID: "visitor",
		PublisherRTTMillis: 17.25, PublisherRTTObservedAt: at,
		ToPublisher: NetworkDirection{
			Delivery: "relay", ObservedAt: at,
			RelayServiceID: "relay-service", RelayID: "relay", RelayRunID: "relay-run", RelayRegion: "region",
			PublisherConnectionID: "connection", ConnectionSlot: 1, ConnectionAssignmentRevision: ^uint64(0),
			ConnectorRelayTransport: "quic", ConnectorRelayRTTMillis: 2.5, ConnectorRelayRTTObservedAt: at,
			RelayPublisherTransport: "wss", RelayPublisherRTTMillis: 3.75, RelayPublisherRTTObservedAt: at,
		},
		FromPublisher: NetworkDirection{Delivery: "direct", ObservedAt: at},
	}
	wire, err := json.Marshal(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), `"connection_assignment_revision":"18446744073709551615"`) {
		t.Fatal("binding revision lost its integer precision", string(wire))
	}
	var got NetworkPath
	if err := json.Unmarshal(wire, &got); err != nil || got != path {
		t.Fatal("directional observation changed", got, string(wire), err)
	}
	path.AccessPath = "public"
	path.IngressID, path.IngressRunID, path.IngressRegion = "ingress", "ingress-run", "ingress-region"
	path.ToPublisher.IngressRelayTransport = "quic"
	path.ToPublisher.IngressRelayRTTMillis = 9.5
	path.ToPublisher.IngressRelayRTTObservedAt = at
	wire, err = json.Marshal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(wire, &got); err != nil || got != path {
		t.Fatal("public directional observation changed", got, string(wire), err)
	}
}

func TestNetworkPathJSONKeepsUsableIndependentObservations(t *testing.T) {
	wire := `{
		"version": 2,
		"access_path": "public",
		"ingress_id": "ingress",
		"ingress_region": {"future": "shape"},
		"publisher_rtt_ms": {"future": "shape"},
		"publisher_rtt_observed_at": "invalid",
		"unknown": {"new": true},
		"to_publisher": {
			"delivery": "relay",
			"observed_at": "2026-12-10T12:00:00Z",
			"relay_service_id": "relay-service",
			"relay_id": "relay",
			"relay_run_id": "relay-run",
			"publisher_connection_id": "connection",
			"connection_slot": 1,
			"connection_assignment_revision": "18446744073709551615",
			"ingress_relay_rtt_ms": "future shape",
			"relay_publisher_transport": "wss",
			"relay_publisher_rtt_ms": 3.25,
			"relay_publisher_rtt_observed_at": "2026-12-10T12:00:00Z"
		},
		"from_publisher": "future shape"
	}`
	path := NetworkPath{ServiceID: "discard", FromPublisher: NetworkDirection{Delivery: "direct"}}
	if err := json.Unmarshal([]byte(wire), &path); err != nil {
		t.Fatal(err)
	}
	if path.AccessPath != "public" || path.IngressID != "ingress" || path.ToPublisher.RelayID != "relay" || path.ToPublisher.ConnectionAssignmentRevision != ^uint64(0) || path.ToPublisher.RelayPublisherRTTMillis != 3.25 || path.ToPublisher.ObservedAt.IsZero() {
		t.Fatal("invalid optional observation erased usable fields", path)
	}
	if path.IngressRegion != "" || path.PublisherRTTMillis != 0 || !path.PublisherRTTObservedAt.IsZero() || path.ToPublisher.IngressRelayRTTMillis != 0 || path.FromPublisher != (NetworkDirection{}) || path.ServiceID != "" {
		t.Fatal("invalid observation retained old or partial data", path)
	}
}

func TestNetworkPathLegacyFieldsDoNotBecomeDirectionalObservations(t *testing.T) {
	wire := `{
		"version": 1, "ingress_id": "ingress", "service_id": "service",
		"relay_service_id": "legacy-service", "relay_id": "legacy-relay", "relay_run_id": "legacy-run",
		"relay_region": "legacy-region", "publisher_connection_id": "legacy-connection",
		"connection_slot": 1, "connection_assignment_revision": "123",
		"publisher_transport": "quic", "ingress_relay_transport": "wss",
		"ingress_relay_rtt_ms": 20,
		"publisher_rtt_ms": 7, "publisher_rtt_observed_at": "2026-12-10T12:00:00Z"
	}`
	var path NetworkPath
	if err := json.Unmarshal([]byte(wire), &path); err != nil {
		t.Fatal(err)
	}
	if path.AccessPath != "" || path.ToPublisher != (NetworkDirection{}) || path.FromPublisher != (NetworkDirection{}) {
		t.Fatal("legacy fields selected a delivery direction", path)
	}
	if path.Version != 1 || path.IngressID != "ingress" || path.ServiceID != "service" {
		t.Fatal("legacy observation lost its version or correlation fields", path)
	}
	if path.PublisherRTTMillis != 0 || !path.PublisherRTTObservedAt.IsZero() {
		t.Fatal("legacy outer hop became peer RTT", path)
	}
	encoded, err := json.Marshal(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"relay_id"`, `"publisher_transport"`, `"connection_slot"`, `"to_publisher"`, `"from_publisher"`, `"publisher_rtt_ms"`, `"publisher_rtt_observed_at"`} {
		if strings.Contains(string(encoded), field) {
			t.Fatal("legacy or unknown observation was exported", field, string(encoded))
		}
	}
}

func TestNetworkPathPeerRTTRequiresKnownWireSemantics(t *testing.T) {
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, version := range []string{"", "null", "0", "1", "2", "3", `"2"`, `{}`} {
		t.Run(version, func(t *testing.T) {
			wire := `{"service_id":"service","publisher_rtt_ms":7,"publisher_rtt_observed_at":"` + at.Format(time.RFC3339Nano) + `"`
			if version != "" {
				wire += `,"version":` + version
			}
			wire += "}"
			path := NetworkPath{Version: 2, PublisherRTTMillis: 99, PublisherRTTObservedAt: at}
			if err := json.Unmarshal([]byte(wire), &path); err != nil {
				t.Fatal(err)
			}
			if path.ServiceID != "service" {
				t.Fatal("unknown RTT semantics erased correlation fields", path)
			}
			if version == "2" {
				if path.PublisherRTTMillis != 7 || !path.PublisherRTTObservedAt.Equal(at) {
					t.Fatal("version 2 lost its measured peer RTT", path)
				}
			} else if path.PublisherRTTMillis != 0 || !path.PublisherRTTObservedAt.IsZero() {
				t.Fatal("unknown RTT semantics became a peer measurement", path)
			}
		})
	}
}

func TestNetworkDirectionJSONDoesNotInventSlotZero(t *testing.T) {
	slots := []string{"", "null", `"future"`, "{}", "-1", "256", "0.5"}
	for slot := range 256 {
		slots = append(slots, strconv.Itoa(slot))
	}
	for _, slot := range slots {
		t.Run(slot, func(t *testing.T) {
			wire := `{"delivery":"relay","publisher_connection_id":"connection","connection_assignment_revision":"17","relay_publisher_rtt_ms":7.25`
			if slot != "" {
				wire += `,"connection_slot":` + slot
			}
			wire += "}"
			var direction NetworkDirection
			if err := json.Unmarshal([]byte(wire), &direction); err != nil {
				t.Fatal(err)
			}
			known := slot == "0" || slot == "1"
			if (direction.ConnectionAssignmentRevision == 17) != known {
				t.Fatal("unknown slot became an exact binding", slot, direction)
			}
			if slot == "1" && direction.ConnectionSlot != 1 || slot == "0" && direction.ConnectionSlot != 0 {
				t.Fatal("known slot changed", slot, direction)
			}
			if direction.Delivery != "relay" || direction.PublisherConnectionID != "connection" || direction.RelayPublisherRTTMillis != 7.25 {
				t.Fatal("unknown slot erased independent observations", slot, direction)
			}
		})
	}
}

func TestNetworkPathContextOwnsValueSnapshot(t *testing.T) {
	path := NetworkPath{
		AccessPath: "public", PublisherRTTMillis: 17,
		ToPublisher:   NetworkDirection{Delivery: "direct"},
		FromPublisher: NetworkDirection{Delivery: "relay", RelayID: "original"},
	}
	calls := 0
	source := WithNetworkPathSource(t.Context(), func() NetworkPath {
		calls++
		return path
	})
	snapshot, ok := NetworkPathFromContext(source)
	if !ok || snapshot != path || calls != 1 {
		t.Fatal("source observation was not returned", snapshot, calls)
	}
	ctx := WithNetworkPath(source, snapshot)
	path.FromPublisher.RelayID = "replacement"
	snapshot.ToPublisher.Delivery = "relay"
	frozen, ok := NetworkPathFromContext(ctx)
	if !ok || frozen.FromPublisher.RelayID != "original" || frozen.ToPublisher.Delivery != "direct" || calls != 1 {
		t.Fatal("snapshot retained mutable source state", frozen, calls)
	}
	if _, ok := NetworkPathFromContext(t.Context()); ok {
		t.Fatal("missing path was invented")
	}
}
