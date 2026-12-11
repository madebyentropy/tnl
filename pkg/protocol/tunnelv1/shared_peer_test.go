package tunnelv1

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"testing"
	"time"
)

func sharedPeerCarrierFixture() ServiceForwardingHeader {
	h := publicServiceAdmissionFixture()
	h.ExpiresAt, h.ServingUntil = h.ExpiresAt.Round(0).UTC(), h.ServingUntil.Round(0).UTC()
	h.Kind = ServicePeerCarrierStream
	h.PublicService.DestinationPort = 0
	h.SourceIP, h.VisitorConnectionID = "", ""
	h.ExpiresAt, h.ServingUntil = time.Unix(1800000000, 0).UTC(), time.Unix(1800000001, 0).UTC()
	h.Peer = &ServicePeerOffer{ServerName: "app.example", Mode: ServicePeerCarrier, PeerID: testOpaqueID(IngressPeerPrefix), Revision: 1,
		Authority: &VisitorSourceAuthority{ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: h.RunNumber, EndpointRevision: 1,
			IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressLeaseRevision: h.PublicService.IngressLeaseRevision,
			VisitorPolicyRevision: 1, ValidUntil: 1800000000, MAC: bytes.Repeat([]byte{1}, 32)}}
	return h
}

func TestSharedPeerCarrierOperationsAreNotVisitorAdmission(t *testing.T) {
	for _, mode := range []ServicePeerMode{ServicePeerCarrier, ServicePeerReserve, ServicePeerRelease, ServicePeerRenew} {
		h := sharedPeerCarrierFixture()
		h.Peer.Mode = mode
		if mode == ServicePeerReserve || mode == ServicePeerRelease {
			h.VisitorConnectionID = testOpaqueID("vc_")
		}
		var wire bytes.Buffer
		if err := WriteServiceForwardingHeader(&wire, h); err != nil {
			t.Fatal(mode, err)
		}
		got, err := ReadServiceForwardingHeader(&wire)
		if err != nil || !reflect.DeepEqual(got, h) {
			t.Fatal("carrier operation did not round trip", mode, err)
		}
		if mode == ServicePeerCarrier || mode == ServicePeerRenew {
			h.VisitorConnectionID = testOpaqueID("vc_")
		} else {
			h.VisitorConnectionID = ""
		}
		if err := h.Validate(); err == nil {
			t.Fatal("operation borrowed the wrong visitor scope", mode)
		}
	}
	for name, mutate := range map[string]func(*ServiceForwardingHeader){
		"protocol version":    func(h *ServiceForwardingHeader) { h.ProtocolVersion++ },
		"foreign peer":        func(h *ServiceForwardingHeader) { h.Peer.PeerID = testOpaqueID("cpp_") },
		"missing offer":       func(h *ServiceForwardingHeader) { h.Peer = nil },
		"missing authority":   func(h *ServiceForwardingHeader) { h.Peer.Authority = nil },
		"missing revision":    func(h *ServiceForwardingHeader) { h.Peer.Revision = 0 },
		"foreign run":         func(h *ServiceForwardingHeader) { h.Peer.Authority.RunNumber++ },
		"foreign ingress":     func(h *ServiceForwardingHeader) { h.Peer.Authority.IngressRunID = testOpaqueID("ir_b") },
		"visitor source":      func(h *ServiceForwardingHeader) { h.SourceIP = "192.0.2.1" },
		"visitor destination": func(h *ServiceForwardingHeader) { h.PublicService.DestinationPort = 443 },
		"visitor mode":        func(h *ServiceForwardingHeader) { h.Peer.Mode = ServicePeerVisitor },
	} {
		t.Run(name, func(t *testing.T) {
			h := sharedPeerCarrierFixture()
			mutate(&h)
			if err := h.Validate(); err == nil {
				t.Fatal("invalid carrier accepted")
			}
			var out bytes.Buffer
			if err := WriteServiceForwardingHeader(&out, h); err == nil || out.Len() != 0 {
				t.Fatal("invalid carrier wrote bytes", err)
			}
			wire, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReadServiceForwardingHeader(frame(string(wire))); err == nil {
				t.Fatal("invalid carrier accepted from wire")
			}
		})
	}
}

func TestSharedPeerIntroductionDoesNotReadVisitorBytes(t *testing.T) {
	h := publicServiceAdmissionFixture()
	h.ExpiresAt, h.ServingUntil = h.ExpiresAt.Round(0).UTC(), h.ServingUntil.Round(0).UTC()
	h.Peer = &ServicePeerOffer{ServerName: "app.example", Mode: ServicePeerVisitor, PeerID: testOpaqueID(IngressPeerPrefix)}
	finish := ServicePeerFinish{ProtocolVersion: Version, Kind: ServicePeerFinishStream, PeerID: h.Peer.PeerID, VisitorConnectionID: h.VisitorConnectionID}
	for _, completion := range []bool{false, true} {
		var wire bytes.Buffer
		var err error
		if completion {
			err = WriteServicePeerFinish(&wire, finish)
		} else {
			err = WriteServiceForwardingHeader(&wire, h)
		}
		if err != nil {
			t.Fatal(err)
		}
		n := wire.Len()
		wire.WriteString("visitor TLS")
		got, end, err := ReadServicePeerIntroduction(&wire)
		if err != nil {
			t.Fatal(err)
		}
		if completion {
			if end == nil || *end != finish {
				t.Fatal("lost completion introduction")
			}
		} else if end != nil || !reflect.DeepEqual(got, h) {
			t.Fatal("lost visitor introduction")
		}
		if rest, _ := io.ReadAll(&wire); string(rest) != "visitor TLS" {
			t.Fatal("decoder consumed visitor bytes", string(rest))
		}
		var encoded bytes.Buffer
		if completion {
			_ = WriteServicePeerFinish(&encoded, finish)
		} else {
			_ = WriteServiceForwardingHeader(&encoded, h)
		}
		for cut := range n {
			if _, _, err := ReadServicePeerIntroduction(bytes.NewReader(encoded.Bytes()[:cut])); err == nil {
				t.Fatal("accepted truncated introduction", cut)
			}
		}
	}
}

func TestSharedPeerControlRejectsForeignPayloads(t *testing.T) {
	h := sharedPeerCarrierFixture()
	capacity := PeerControlMessage{Number: 1, Kind: PeerControlCapacity, Deadline: h.ExpiresAt, VisitorConnectionID: testOpaqueID("vc_")}
	renewHeader := h
	offer := *h.Peer
	offer.Mode = ServicePeerRenew
	renewHeader.Peer = &offer
	renew := PeerControlMessage{Number: 3, Kind: PeerControlRenew, Deadline: h.ExpiresAt, Header: &renewHeader, Proof: bytes.Repeat([]byte{1}, 32)}
	reply := PeerControlMessage{Number: 4, Kind: PeerControlCapacity, Deadline: h.ExpiresAt, Reply: true, Code: CapacityExceeded}
	for _, m := range []PeerControlMessage{capacity, renew, reply} {
		var wire bytes.Buffer
		if err := WritePeerControl(&wire, m); err != nil {
			t.Fatal(err)
		}
		n := wire.Len()
		encoded := bytes.Clone(wire.Bytes())
		got, err := ReadPeerControl(&wire)
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatal("lost control exchange", err)
		}
		for cut := range n {
			if _, err := ReadPeerControl(bytes.NewReader(encoded[:cut])); err == nil {
				t.Fatal("accepted truncated control", cut)
			}
		}
	}
	for _, m := range []PeerControlMessage{
		{Number: 1, Kind: PeerControlCapacity, Deadline: h.ExpiresAt, VisitorConnectionID: capacity.VisitorConnectionID, Header: &h},
		{Number: 1, Kind: "activate", Deadline: h.ExpiresAt, Header: &h},
		{Number: 1, Kind: PeerControlRenew, Deadline: h.ExpiresAt, Header: &h, Proof: renew.Proof},
		{Number: 1, Kind: PeerControlRenew, Deadline: h.ExpiresAt, Header: &renewHeader},
		{Number: 1, Kind: PeerControlCapacity, Deadline: h.ExpiresAt, Reply: true, VisitorConnectionID: capacity.VisitorConnectionID},
	} {
		var wire bytes.Buffer
		if err := WritePeerControl(&wire, m); err == nil || wire.Len() != 0 {
			t.Fatal("invalid control payload wrote bytes")
		}
	}
}

func TestSharedPeerActivationBounds(t *testing.T) {
	want := ServicePeerActivation{PeerID: testOpaqueID(IngressPeerPrefix), Revision: 2}
	var encoded bytes.Buffer
	if err := WriteServicePeerActivation(&encoded, want); err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(encoded.Bytes())
	encoded.WriteString("peer packets")
	got, err := ReadServicePeerActivation(&encoded)
	if err != nil || got != want || encoded.String() != "peer packets" {
		t.Fatal("activation consumed packets or changed its binding", got, err)
	}
	for cut := range len(wire) {
		if _, err := ReadServicePeerActivation(bytes.NewReader(wire[:cut])); err == nil {
			t.Fatal("accepted truncated activation", cut)
		}
	}
	for _, body := range []string{
		`{}`, `{"peer_id":"foreign","revision":2}`,
		`{"peer_id":"` + want.PeerID + `","revision":0}`,
		`{"peer_id":"` + want.PeerID + `","revision":2,"visitor_connection_id":"visitor"}`,
	} {
		if _, err := ReadServicePeerActivation(frame(body)); err == nil {
			t.Fatal("accepted invalid activation", body)
		}
	}
	for _, invalid := range []ServicePeerActivation{{PeerID: want.PeerID}, {Revision: 2}} {
		var wire bytes.Buffer
		if err := WriteServicePeerActivation(&wire, invalid); err == nil || wire.Len() != 0 {
			t.Fatal("invalid activation wrote bytes")
		}
	}
}
