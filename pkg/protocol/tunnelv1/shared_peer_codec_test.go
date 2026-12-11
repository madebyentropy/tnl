package tunnelv1

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"testing"
)

func testSharedPeerCodecBounds[T any](t *testing.T, valid, invalid []T, write func(io.Writer, T) error, read func(io.Reader) (T, error)) {
	t.Helper()
	for _, value := range invalid {
		var out bytes.Buffer
		if err := write(&out, value); err == nil || out.Len() != 0 {
			t.Fatal("invalid shared peer value wrote bytes", err)
		}
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := read(frame(string(wire))); err == nil {
			t.Fatal("invalid shared peer value was accepted")
		}
	}
	for _, value := range valid {
		var out bytes.Buffer
		if err := write(&out, value); err != nil {
			t.Fatal(err)
		}
		out.WriteString("next exchange")
		got, err := read(&out)
		if err != nil || !reflect.DeepEqual(got, value) || out.String() != "next exchange" {
			t.Fatal("shared peer codec changed value or consumed following bytes", err)
		}
	}
}

func TestSharedPeerBootstrapCodecBounds(t *testing.T) {
	valid := ServicePeerBootstrap{Key: bytes.Repeat([]byte{1}, 32), Proof: bytes.Repeat([]byte{2}, 32)}
	var invalid []ServicePeerBootstrap
	for _, size := range []int{0, 31, 33} {
		invalid = append(invalid, ServicePeerBootstrap{Key: make([]byte, size), Proof: valid.Proof},
			ServicePeerBootstrap{Key: valid.Key, Proof: make([]byte, size)})
	}
	testSharedPeerCodecBounds(t, []ServicePeerBootstrap{valid}, invalid, WriteServicePeerBootstrap, ReadServicePeerBootstrap)
	for _, body := range []string{`{"key":"!","proof":""}`, `{"key":null,"proof":null}`} {
		if _, err := ReadServicePeerBootstrap(frame(body)); err == nil {
			t.Fatal("invalid bootstrap key encoding was accepted")
		}
	}
}

func TestSharedPeerInstalledCodecBounds(t *testing.T) {
	var valid []ServicePeerInstalled
	for _, direct := range []bool{false, true} {
		for _, streams := range []int{1, 4096, 1 << 21} {
			valid = append(valid, ServicePeerInstalled{Direct: direct, Streams: streams})
		}
	}
	valid = append(valid, ServicePeerInstalled{Code: CapacityExceeded})
	testSharedPeerCodecBounds(t, valid,
		[]ServicePeerInstalled{{Streams: -1}, {}, {Streams: 1<<21 + 1},
			{Code: "unknown"}, {Code: CapacityExceeded, Streams: 1}, {Code: CapacityExceeded, Streams: -1},
			{Code: CapacityExceeded, Direct: true}},
		WriteServicePeerInstalled, ReadServicePeerInstalled)
	for _, body := range []string{
		`{"code":"capacity_exceeded","detail":"other peers"}`,
		`{"code":"capacity_exceeded","peer_id":"ipp_1234567890123456789012"}`,
	} {
		if _, err := ReadServicePeerInstalled(frame(body)); err == nil {
			t.Fatal("bootstrap rejection accepted unauthorized detail")
		}
	}
}

func TestSharedPeerActivationCodecBounds(t *testing.T) {
	valid := ServicePeerActivation{PeerID: testOpaqueID(IngressPeerPrefix), Revision: 1}
	testSharedPeerCodecBounds(t, []ServicePeerActivation{valid},
		[]ServicePeerActivation{{PeerID: valid.PeerID}, {Revision: 1}, {PeerID: testOpaqueID("cpp_"), Revision: 1}},
		WriteServicePeerActivation, ReadServicePeerActivation)
}

func FuzzSharedServicePeer(f *testing.F) {
	codecs := []frameReader{
		framedCodec("", 1024, ReadServicePeerBootstrap, WriteServicePeerBootstrap),
		framedCodec("", 1024, ReadServicePeerActivation, WriteServicePeerActivation),
		framedCodec("", 1024, ReadServicePeerInstalled, WriteServicePeerInstalled),
		framedCodec("", MaxServiceHeaderBytes, ReadServiceForwardingHeader, WriteServiceForwardingHeader),
	}
	f.Add(uint8(0), goldenWire(f, "service-peer-bootstrap"))
	f.Add(uint8(1), goldenWire(f, "service-peer-activation"))
	var header bytes.Buffer
	_ = WriteServiceForwardingHeader(&header, sharedPeerCarrierFixture())
	f.Add(uint8(2), goldenWire(f, "service-peer-installed"))
	f.Add(uint8(2), goldenWire(f, "service-peer-rejected"))
	f.Add(uint8(3), header.Bytes())
	f.Fuzz(func(t *testing.T, kind uint8, wire []byte) {
		codecs[int(kind)%len(codecs)].roundTrip(t, bytes.NewReader(wire))
	})
}
