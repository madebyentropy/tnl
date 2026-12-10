package tunnelv1

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestServicePeerParametersRejectInvalidAndTruncatedWire(t *testing.T) {
	valid := ServicePeerParameters{ProtocolVersion: Version, PairID: "ipp_1234567890123456789012", DeliveryID: "AQEBAQEBAQEBAQEBAQEBAQ", Direct: true}
	for _, change := range []func(*ServicePeerParameters){
		func(p *ServicePeerParameters) { p.ProtocolVersion++ },
		func(p *ServicePeerParameters) { p.PairID = "cpp_1234567890123456789012" },
		func(p *ServicePeerParameters) { p.DeliveryID = "" },
		func(p *ServicePeerParameters) { p.DeliveryID += "=" },
	} {
		invalid := valid
		change(&invalid)
		var out bytes.Buffer
		if err := WriteServicePeerParameters(&out, invalid); err == nil || out.Len() != 0 {
			t.Fatal("invalid parameters wrote bytes")
		}
		wire, err := json.Marshal(invalid)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadServicePeerParameters(frame(string(wire))); err == nil {
			t.Fatal("invalid parameters were accepted")
		}
	}
	for _, direct := range []bool{false, true} {
		valid.Direct = direct
		var out bytes.Buffer
		if err := WriteServicePeerParameters(&out, valid); err != nil {
			t.Fatal(err)
		}
		wire := bytes.Clone(out.Bytes())
		for n := range len(wire) {
			if _, err := ReadServicePeerParameters(bytes.NewReader(wire[:n])); err == nil {
				t.Fatalf("accepted truncation %d", n)
			}
		}
	}
	r := &headerOnlyReader{header: bytes.NewReader(binary.BigEndian.AppendUint32(nil, 1025))}
	if _, err := ReadServicePeerParameters(r); err == nil || r.payloadReads != 0 {
		t.Fatal("oversized parameters read payload", err)
	}
}

func TestServicePeerReadyMarker(t *testing.T) {
	var out bytes.Buffer
	if err := WriteServicePeerReady(&out); err != nil || !bytes.Equal(out.Bytes(), []byte{1}) {
		t.Fatal("ready marker", err)
	}
	if err := ReadServicePeerReady(&out); err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{nil, {0}, {2}} {
		if err := ReadServicePeerReady(bytes.NewReader(wire)); err == nil {
			t.Fatal("invalid ready marker was accepted")
		}
	}
	cause := errors.New("write failed")
	if err := WriteServicePeerReady(&failingWriter{failAt: 1, failure: cause}); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	if err := WriteServicePeerReady(&failingWriter{failAt: 1, short: true}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

func FuzzServicePeerParameters(f *testing.F) {
	f.Add(goldenWire(f, "service-peer"))
	f.Fuzz(func(t *testing.T, wire []byte) {
		p, err := ReadServicePeerParameters(bytes.NewReader(wire))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := WriteServicePeerParameters(&out, p); err != nil {
			t.Fatal(err)
		}
		got, err := ReadServicePeerParameters(&out)
		if err != nil || !reflect.DeepEqual(got, p) {
			t.Fatal("parameters changed", err)
		}
	})
}
