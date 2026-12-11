package tunnelv1

import (
	"bytes"
	"encoding/binary"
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
		wire := bytes.Clone(out.Bytes())
		out.WriteString("next exchange")
		got, err := read(&out)
		if err != nil || !reflect.DeepEqual(got, value) || out.String() != "next exchange" {
			t.Fatal("shared peer codec changed value or consumed following bytes", err)
		}
		for cut := range len(wire) {
			if _, err := read(bytes.NewReader(wire[:cut])); err == nil {
				t.Fatal("accepted truncated shared peer message", cut)
			}
		}
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		body = append(body[:len(body)-1], []byte(`,"run_token":"foreign-authority"}`)...)
		if _, err := read(frame(string(body))); err == nil {
			t.Fatal("shared peer codec accepted foreign authority")
		}
	}
	header := &headerOnlyReader{header: bytes.NewReader(binary.BigEndian.AppendUint32(nil, 1025))}
	if _, err := read(header); err == nil || header.payloadReads != 0 {
		t.Fatal("oversized shared peer message read payload", err)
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

func fuzzSharedPeerCodec[T any](t *testing.T, wire []byte, write func(io.Writer, T) error, read func(io.Reader) (T, error)) {
	t.Helper()
	value, err := read(bytes.NewReader(wire))
	if err != nil {
		return
	}
	var out bytes.Buffer
	if err := write(&out, value); err != nil {
		t.Fatal(err)
	}
	got, err := read(&out)
	if err != nil || !reflect.DeepEqual(got, value) {
		t.Fatal("shared peer value changed", err)
	}
}

func FuzzSharedServicePeer(f *testing.F) {
	f.Add(uint8(0), goldenWire(f, "service-peer-bootstrap"))
	f.Add(uint8(1), goldenWire(f, "service-peer-activation"))
	var header bytes.Buffer
	_ = WriteServiceForwardingHeader(&header, sharedPeerCarrierFixture())
	f.Add(uint8(2), goldenWire(f, "service-peer-installed"))
	f.Add(uint8(2), goldenWire(f, "service-peer-rejected"))
	f.Add(uint8(3), header.Bytes())
	f.Fuzz(func(t *testing.T, kind uint8, wire []byte) {
		switch kind % 4 {
		case 0:
			fuzzSharedPeerCodec(t, wire, WriteServicePeerBootstrap, ReadServicePeerBootstrap)
		case 1:
			fuzzSharedPeerCodec(t, wire, WriteServicePeerActivation, ReadServicePeerActivation)
		case 2:
			fuzzSharedPeerCodec(t, wire, WriteServicePeerInstalled, ReadServicePeerInstalled)
		case 3:
			fuzzSharedPeerCodec(t, wire, WriteServiceForwardingHeader, ReadServiceForwardingHeader)
		}
	})
}
