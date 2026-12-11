package tunnelv1

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func servicePeerBatchFixture(ids ...string) ServiceForwardingHeader {
	h := sharedPeerCarrierFixture()
	h.Peer.Mode, h.Peer.VisitorConnectionIDs = ServicePeerReserveBatch, ids
	return h
}

func servicePeerBatchIDs(count int) []string {
	ids := make([]string, count)
	for i := range ids {
		ids[i] = fmt.Sprintf("vc_%022d", i)
	}
	return ids
}

func TestServicePeerReserveBatchGolden(t *testing.T) {
	h := servicePeerBatchFixture(testOpaqueID("vc_"), "vc_bbbbbbbbbbbbbbbbbbbbbb")
	assertGoldenFrame(t, "service-peer-reserve-batch", h, WriteServiceForwardingHeader, ReadServiceForwardingHeader)
	wire := goldenWire(t, "service-peer-reserve-batch")
	for cut := range len(wire) {
		if _, err := ReadServiceForwardingHeader(bytes.NewReader(wire[:cut])); err == nil {
			t.Fatal("accepted truncated batch", cut)
		}
	}
}

func TestServicePeerReserveBatchCommandAndFrameBounds(t *testing.T) {
	for _, count := range []int{1, MaxServicePeerReserveBatchIDs} {
		h := servicePeerBatchFixture(servicePeerBatchIDs(count)...)
		var wire bytes.Buffer
		if err := WriteServiceForwardingHeader(&wire, h); err != nil {
			t.Fatal("supported batch did not fit the header", count, err)
		}
		if payload := int(binary.BigEndian.Uint32(wire.Bytes()[:4])); payload != wire.Len()-4 || payload > MaxServiceHeaderBytes {
			t.Fatal("batch escaped the existing header frame bound", payload)
		}
		wire.WriteString("next stream bytes")
		got, err := ReadServiceForwardingHeader(&wire)
		if err != nil || !reflect.DeepEqual(got, h) || wire.String() != "next stream bytes" {
			t.Fatal("batch changed fields or consumed following bytes", err)
		}
	}
	h := servicePeerBatchFixture(servicePeerBatchIDs(MaxServicePeerReserveBatchIDs)...)
	maximum := strings.Repeat("\x01", 256)
	h.PublicService.IngressID, h.Peer.Authority.IngressID = maximum, maximum
	h.RelayID, h.RelayServiceID = maximum, maximum
	if err := h.Validate(); err != nil {
		t.Fatal("large metadata fixture is structurally invalid", err)
	}
	var wire bytes.Buffer
	if err := WriteServiceForwardingHeader(&wire, h); err == nil || wire.Len() != 0 {
		t.Fatal("oversized batch metadata escaped the frame bound or wrote partial bytes", err)
	}
	reader := &headerOnlyReader{header: bytes.NewReader(binary.BigEndian.AppendUint32(nil, MaxServiceHeaderBytes+1))}
	if _, err := ReadServiceForwardingHeader(reader); err == nil || reader.payloadReads != 0 {
		t.Fatal("oversized frame attempted a payload read", err, reader.payloadReads)
	}
}

func TestServicePeerReserveBatchRejectsMalformedLists(t *testing.T) {
	for name, change := range map[string]func(*ServiceForwardingHeader){
		"missing": func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs = nil },
		"empty":   func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs = []string{} },
		"over limit": func(h *ServiceForwardingHeader) {
			h.Peer.VisitorConnectionIDs = servicePeerBatchIDs(MaxServicePeerReserveBatchIDs + 1)
		},
		"duplicate":    func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[1] = h.Peer.VisitorConnectionIDs[0] },
		"empty ID":     func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[1] = "" },
		"wrong prefix": func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[1] = testOpaqueID("pc_") },
		"short ID":     func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[1] = "vc_a" },
		"long ID":      func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[1] += "a" },
		"invalid byte": func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[1] = "vc_" + strings.Repeat("_", 22) },
		"singular ID":  func(h *ServiceForwardingHeader) { h.VisitorConnectionID = testOpaqueID("vc_") },
		"visitor stream": func(h *ServiceForwardingHeader) {
			h.Kind, h.SourceIP, h.VisitorConnectionID = ServiceForwardingStream, "192.0.2.1", testOpaqueID("vc_")
			h.PublicService.DestinationPort = 443
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := servicePeerBatchFixture(servicePeerBatchIDs(2)...)
			change(&h)
			if h.Validate() == nil {
				t.Fatal("invalid reservation batch passed validation")
			}
			var wire bytes.Buffer
			if err := WriteServiceForwardingHeader(&wire, h); err == nil || wire.Len() != 0 {
				t.Fatal("invalid batch wrote bytes", err)
			}
			raw, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReadServiceForwardingHeader(frame(string(raw))); err == nil {
				t.Fatal("invalid batch was accepted from the wire")
			}
		})
	}
	h := servicePeerBatchFixture(servicePeerBatchIDs(2)...)
	body, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	list, err := json.Marshal(h.Peer.VisitorConnectionIDs)
	if err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []string{`null`, `""`, `{}`, `[null]`, `[1]`, `["vc_aaaaaaaaaaaaaaaaaaaaaa",null]`} {
		raw := strings.Replace(string(body), string(list), malformed, 1)
		if raw == string(body) {
			t.Fatal("fixture did not replace the batch list")
		}
		if _, err := ReadServiceForwardingHeader(frame(raw)); err == nil {
			t.Fatal("malformed batch list accepted", malformed)
		}
	}
}

func TestServicePeerReserveBatchListBelongsOnlyToBatchMode(t *testing.T) {
	for _, mode := range []ServicePeerMode{"", ServicePeerCarrier, ServicePeerRenew, ServicePeerReserve, ServicePeerRelease, ServicePeerVisitor} {
		h := sharedPeerCarrierFixture()
		h.Peer.Mode = mode
		if mode == ServicePeerReserve || mode == ServicePeerRelease {
			h.VisitorConnectionID = testOpaqueID("vc_")
		}
		if mode == "" || mode == ServicePeerVisitor {
			h = publicServiceAdmissionFixture()
			h.Peer = &ServicePeerOffer{ServerName: "app.example", Mode: mode, PeerID: testOpaqueID(IngressPeerPrefix)}
		}
		if err := h.Validate(); err != nil {
			t.Fatal("existing mode fixture is invalid", mode, err)
		}
		for _, ids := range [][]string{{}, servicePeerBatchIDs(1)} {
			h.Peer.VisitorConnectionIDs = ids
			if h.Validate() == nil {
				t.Fatal("another mode accepted the batch field", mode)
			}
		}
	}
}

func TestSameServiceStreamComparesBoundedReservationBatch(t *testing.T) {
	header := servicePeerBatchFixture(servicePeerBatchIDs(2)...)
	copyHeader := func() ServiceForwardingHeader {
		h := header
		offer := *h.Peer
		offer.VisitorConnectionIDs = slices.Clone(offer.VisitorConnectionIDs)
		h.Peer = &offer
		return h
	}
	if !SameServiceStream(header, copyHeader()) {
		t.Fatal("equal batch slices required shared storage")
	}
	for name, change := range map[string]func(*ServiceForwardingHeader){
		"hostname":     func(h *ServiceForwardingHeader) { h.Peer.ServerName = "other.example" },
		"direct":       func(h *ServiceForwardingHeader) { h.Peer.Direct = !h.Peer.Direct },
		"mode":         func(h *ServiceForwardingHeader) { h.Peer.Mode = ServicePeerReserve },
		"peer":         func(h *ServiceForwardingHeader) { h.Peer.PeerID = "ipp_bbbbbbbbbbbbbbbbbbbbbb" },
		"revision":     func(h *ServiceForwardingHeader) { h.Peer.Revision++ },
		"authority":    func(h *ServiceForwardingHeader) { a := *h.Peer.Authority; h.Peer.Authority = &a },
		"no authority": func(h *ServiceForwardingHeader) { h.Peer.Authority = nil },
		"visitor":      func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs[0] = testOpaqueID("vc_") },
		"order":        func(h *ServiceForwardingHeader) { slices.Reverse(h.Peer.VisitorConnectionIDs) },
		"length":       func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs = h.Peer.VisitorConnectionIDs[:1] },
		"missing":      func(h *ServiceForwardingHeader) { h.Peer.VisitorConnectionIDs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			other := copyHeader()
			change(&other)
			if SameServiceStream(header, other) || SameServiceStream(other, header) {
				t.Fatal("different batch identity compared equal")
			}
		})
	}
	over := servicePeerBatchFixture(servicePeerBatchIDs(MaxServicePeerReserveBatchIDs + 1)...)
	if SameServiceStream(over, over) {
		t.Fatal("comparison accepted a batch outside the command bound")
	}
	// the existing no-batch peer representation still omits the new field.
	ordinary := &ServicePeerOffer{ServerName: "app.example"}
	encoded, err := json.Marshal(ordinary)
	if err != nil || string(encoded) != `{"server_name":"app.example","direct":false}` {
		t.Fatal("existing peer JSON changed", string(encoded), err)
	}
}

func FuzzServicePeerReserveBatch(f *testing.F) {
	f.Add(goldenWire(f, "service-peer-reserve-batch"))
	f.Fuzz(func(t *testing.T, wire []byte) {
		h, err := ReadServiceForwardingHeader(bytes.NewReader(wire))
		if err != nil || h.Peer == nil || h.Peer.Mode != ServicePeerReserveBatch {
			return
		}
		if len(h.Peer.VisitorConnectionIDs) == 0 || len(h.Peer.VisitorConnectionIDs) > MaxServicePeerReserveBatchIDs || h.VisitorConnectionID != "" {
			t.Fatal("decoded batch escaped its command bound")
		}
		if err := WriteServiceForwardingHeader(io.Discard, h); err != nil {
			encoded, marshalErr := json.Marshal(h)
			if marshalErr != nil || len(encoded) <= MaxServiceHeaderBytes {
				t.Fatal("accepted batch failed canonical framing within the header bound", err, marshalErr)
			}
		}
	})
}
