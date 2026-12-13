package tunnelv1

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func observationFixture() NetworkPathObservation {
	slot := uint8(0)
	return NetworkPathObservation{Version: 1, Number: 2, AccessPath: "connector",
		ServiceID: "svc_" + strings.Repeat("A", 22), ServiceRunID: "srun_" + strings.Repeat("B", 22),
		PeerID: "cpp_" + strings.Repeat("C", 22), BindingGeneration: 3, ObservedAt: time.Now().UTC(),
		Delivery: "relay", ConnectionSlot: &slot,
		Relays: []NetworkPathRelay{{Connection: ServicePublisherConnectionRef{
			ServiceID: "svc_" + strings.Repeat("A", 22), ServiceRunID: "srun_" + strings.Repeat("B", 22),
			RunNumber: 1, PublisherConnectionID: "pc_" + strings.Repeat("D", 22), ConnectionSlot: 0,
			ConnectionAssignmentRevision: 2, RelayServiceID: "relay-west"},
			RelayID: "relay-1", RelayRunID: "rr_" + strings.Repeat("E", 22), RelayLeaseRevision: 1,
			Hop: NetworkPathHop{Transport: "wss", RTTMillis: 8, ObservedAt: time.Now().UTC()}}},
	}
}

func TestNetworkPathObservationBoundsAndIndependentFreshness(t *testing.T) {
	o := observationFixture()
	o.Relays[0].Hop.ObservedAt = o.ObservedAt.Add(-2 * time.Minute)
	var wire bytes.Buffer
	if err := WriteNetworkPathObservation(&wire, o); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadNetworkPathObservation(&wire)
	if err != nil || !reflect.DeepEqual(o, decoded) {
		t.Fatal(decoded, err)
	}
	fresh, ok := decoded.Fresh(time.Now())
	if !ok || fresh.Delivery != "relay" || fresh.Relays[0].Hop.RTTMillis != 0 || fresh.Relays[0].Hop.Transport != "wss" {
		t.Fatal("hop expiry erased selection or retained old RTT", fresh)
	}
	*fresh.ConnectionSlot = 1
	fresh.Relays[0].RelayID = "mutated"
	if *decoded.ConnectionSlot != 0 || decoded.Relays[0].RelayID == "mutated" {
		t.Fatal("snapshot aliases receiver state")
	}
	for _, age := range []time.Duration{-time.Second, 2 * time.Minute} {
		o.ObservedAt = time.Now().Add(-age)
		if _, ok := o.Fresh(time.Now()); ok {
			t.Fatal("accepted future or expired selection")
		}
	}
	if _, err := ReadNetworkPathObservation(bytes.NewReader(binary.BigEndian.AppendUint32(nil, MaxNetworkPathObservationBytes+1))); err == nil {
		t.Fatal("accepted oversized diagnostic frame")
	}
}

func TestNetworkPathObservationRejectsUnboundClaims(t *testing.T) {
	for _, change := range []func(*NetworkPathObservation){
		func(o *NetworkPathObservation) { o.Relays = append(o.Relays, o.Relays[0]) },
		func(o *NetworkPathObservation) { o.Relays = nil },
		func(o *NetworkPathObservation) { o.ConnectionSlot = nil },
		func(o *NetworkPathObservation) { o.Delivery = "direct" },
		func(o *NetworkPathObservation) { o.AccessPath = "public" },
		func(o *NetworkPathObservation) {
			o.Relays[0].Connection.ServiceRunID = "srun_" + strings.Repeat("X", 22)
		},
		func(o *NetworkPathObservation) { o.Relays[0].Connection.ConnectionSlot = 2 },
		func(o *NetworkPathObservation) { o.Number = 0 },
	} {
		o := observationFixture()
		change(&o)
		if o.Validate() == nil {
			t.Fatal("accepted malformed observation", o)
		}
	}
	var p ServiceNetworkPath
	if err := json.Unmarshal([]byte(`{"ingress_region":"local","observation":{"version":"unsupported"},"future":true}`), &p); err != nil ||
		p.Observation != nil || p.IngressRegion != "local" {
		t.Fatal("bad optional diagnostics changed recognized forwarding fields", p, err)
	}
	o := observationFixture()
	raw, _ := json.Marshal(ServiceNetworkPath{Observation: &o})
	if err := json.Unmarshal(raw, &p); err != nil || p.Observation == nil || p.Observation.Number != o.Number {
		t.Fatal("lost optional observation", err)
	}
}

func TestNetworkPathObservationMalformedDiagnosticsPreserveRenewal(t *testing.T) {
	h := sharedPeerCarrierFixture()
	h.Peer.Mode = ServicePeerRenew
	for _, diagnostic := range []string{
		`null`, `[]`, `"future"`, `{"version":"future"}`, `{"version":1,"number":0}`,
		`{"future":"` + strings.Repeat("x", MaxNetworkPathObservationBytes) + `"}`,
	} {
		raw, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		var header map[string]json.RawMessage
		_ = json.Unmarshal(raw, &header)
		header["network_path"] = json.RawMessage(`{"ingress_region":"local","observation":` + diagnostic + `}`)
		wire, err := json.Marshal(map[string]any{
			"number": 1, "kind": PeerControlRenew, "deadline": time.Now().Add(time.Second), "proof": bytes.Repeat([]byte{1}, 32), "header": header,
		})
		if err != nil {
			t.Fatal(err)
		}
		message, err := ReadPeerControl(frame(string(wire)))
		if err != nil || message.Header == nil || message.Header.NetworkPath == nil || message.Header.NetworkPath.Observation != nil ||
			message.Header.NetworkPath.IngressRegion != "local" || message.Header.Peer.PeerID != h.Peer.PeerID {
			t.Fatal("malformed optional diagnostics rejected or changed valid renewal authority", err)
		}
	}
}
