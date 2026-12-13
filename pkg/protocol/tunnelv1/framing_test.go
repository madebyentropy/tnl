package tunnelv1

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func readControl(r io.Reader) error { _, err := ReadControl(r); return err }
func readServiceForwarding(r io.Reader) error {
	_, err := ReadServiceForwardingHeader(r)
	return err
}
func readConnectorPeerVisitor(r io.Reader) error {
	_, err := ReadConnectorPeerVisitorEntry(r)
	return err
}

type frameReader struct {
	name      string
	limit     int
	read      func(io.Reader) error
	roundTrip func(*testing.T, io.Reader)
}

func framedCodec[T any](name string, limit int, read func(io.Reader) (T, error), write func(io.Writer, T) error) frameReader {
	return frameReader{name: name, limit: limit,
		read: func(r io.Reader) error { _, err := read(r); return err },
		roundTrip: func(t *testing.T, r io.Reader) {
			t.Helper()
			value, err := read(r)
			if err != nil {
				return
			}
			var out bytes.Buffer
			if err := write(&out, value); err != nil {
				// canonical escaping can exceed a valid input's frame size.
				encoded, marshalErr := json.Marshal(value)
				if marshalErr != nil || len(encoded) <= limit || out.Len() != 0 {
					t.Fatal("accepted value failed canonical framing within its bound", err, marshalErr)
				}
				return
			}
			got, err := read(&out)
			if err != nil || !reflect.DeepEqual(got, value) || out.Len() != 0 {
				t.Fatal("frame round trip changed its decoded value", err)
			}
		},
	}
}

var frameReaders = []frameReader{
	framedCodec("control-hello", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-hello", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-accepted", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-renew", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-renewed", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-activate", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-activated", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-replace", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-connector-replaced", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("control-accepted", MaxControlBytes, ReadControl, WriteControl),
	framedCodec("connector-peer-visitor-entry", MaxHeaderBytes, ReadConnectorPeerVisitorEntry, WriteConnectorPeerVisitorEntry),
	framedCodec("connector-peer-connectivity", MaxConnectorPeerConnectivityBytes, ReadConnectorPeerConnectivity, WriteConnectorPeerConnectivity),
	framedCodec("service-forwarding-header", MaxServiceHeaderBytes, ReadServiceForwardingHeader, WriteServiceForwardingHeader),
	framedCodec("service-capacity", MaxServiceHeaderBytes, ReadServiceCapacityRequest, WriteServiceCapacityRequest),
	framedCodec("service-peer-bootstrap", 1024, ReadServicePeerBootstrap, WriteServicePeerBootstrap),
	framedCodec("service-peer-installed", 1024, ReadServicePeerInstalled, WriteServicePeerInstalled),
	framedCodec("service-peer-rejected", 1024, ReadServicePeerInstalled, WriteServicePeerInstalled),
	framedCodec("service-peer-activation", 1024, ReadServicePeerActivation, WriteServicePeerActivation),
	framedCodec("service-peer-reserve-batch", MaxServiceHeaderBytes, ReadServiceForwardingHeader, WriteServiceForwardingHeader),
	framedCodec("peer-control-capacity", MaxServiceHeaderBytes+1024, ReadPeerControl, WritePeerControl),
}

func frame(payload string) io.Reader {
	wire := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	return bytes.NewReader(append(wire, payload...))
}

func TestFramedWireFixturesRejectEveryTruncation(t *testing.T) {
	for _, test := range frameReaders {
		t.Run(test.name, func(t *testing.T) {
			wire := goldenWire(t, test.name)
			test.roundTrip(t, bytes.NewReader(wire))
			assertFrameTruncations(t, wire, test.read)
		})
	}
}

func assertFrameTruncations(t *testing.T, wire []byte, read func(io.Reader) error) {
	t.Helper()
	for length := range len(wire) {
		want := io.ErrUnexpectedEOF
		if length == 0 {
			want = io.EOF
		}
		if err := read(bytes.NewReader(wire[:length])); !errors.Is(err, want) {
			t.Fatalf("frame truncated to %d of %d bytes: got %v, want %v", length, len(wire), err, want)
		}
	}
}

type frameReadFailure struct{ err error }

func (r frameReadFailure) Read([]byte) (int, error) { return 0, r.err }

func TestReadFramePayloadPreservesIndependentEOFErrors(t *testing.T) {
	independent := errors.New("independent frame read failure")
	joined := errors.Join(io.EOF, context.Canceled, independent)
	header := binary.BigEndian.AppendUint32(nil, 2)
	for _, test := range []struct {
		name      string
		prefix    []byte
		failure   error
		want      error
		preserved error
		exact     bool
	}{
		{name: "between-frames", failure: io.EOF, want: io.EOF, exact: true},
		{name: "between-frames-independent-failure", failure: joined, want: io.EOF, preserved: joined, exact: true},
		{name: "complete-header-no-payload", prefix: header, failure: io.EOF, want: io.ErrUnexpectedEOF, exact: true},
		{name: "partial-payload", prefix: append(bytes.Clone(header), '{'), failure: io.EOF, want: io.ErrUnexpectedEOF, exact: true},
		{name: "payload-independent-failure", prefix: header, failure: independent, want: independent, exact: true},
		{name: "payload-EOF-with-independent-failure", prefix: header, failure: joined, want: io.ErrUnexpectedEOF, preserved: joined},
		{name: "partial-payload-EOF-with-independent-failure", prefix: append(bytes.Clone(header), '{'), failure: joined, want: io.ErrUnexpectedEOF, preserved: joined},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := io.MultiReader(bytes.NewReader(test.prefix), frameReadFailure{err: test.failure})
			payload, err := readFramePayload(reader, 2)
			if payload != nil || !errors.Is(err, test.want) {
				t.Fatal("frame boundary or truncation classification changed", payload, err)
			}
			if test.exact {
				want := test.want
				if test.preserved != nil {
					want = test.preserved
				}
				if err != want {
					t.Fatal("read failure was unnecessarily replaced or wrapped", err)
				}
			}
			if test.preserved != nil {
				if !errors.Is(err, test.preserved) || !errors.Is(err, independent) || !errors.Is(err, context.Canceled) {
					t.Fatal("truncation erased an independent read failure", err)
				}
			}
			if len(test.prefix) >= 4 && errors.Is(test.failure, io.EOF) && err == io.EOF {
				t.Fatal("payload EOF was mistaken for a clean frame boundary")
			}
		})
	}
}

func goldenWire(t testing.TB, name string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimSpace(string(readFixture(t, name+".frame.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// a payload read is itself a failure: an EOF-only fixture would also pass if
// the size guard were deleted and the reader tried to consume the payload.
type headerOnlyReader struct {
	header       *bytes.Reader
	payloadReads int
}

func (r *headerOnlyReader) Read(p []byte) (int, error) {
	if r.header.Len() != 0 {
		return r.header.Read(p)
	}
	r.payloadReads++
	return 0, errors.New("unexpected payload read")
}

func TestFrameLengthBoundariesAndConsumption(t *testing.T) {
	for _, test := range frameReaders {
		t.Run(test.name, func(t *testing.T) {
			for _, size := range []uint32{0, uint32(test.limit + 1), ^uint32(0)} {
				r := &headerOnlyReader{header: bytes.NewReader(binary.BigEndian.AppendUint32(nil, size))}
				if err := test.read(r); err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || r.payloadReads != 0 {
					t.Fatalf("length %d: error %v, payload reads %d", size, err, r.payloadReads)
				}
			}
			wire := goldenWire(t, test.name)
			// JSON whitespace is legal and lets every public reader reach its exact limit.
			payload := append(bytes.Clone(wire[4:]), bytes.Repeat([]byte(" "), test.limit-len(wire)+4)...)
			atLimit := append(binary.BigEndian.AppendUint32(nil, uint32(test.limit)), payload...)
			r := bytes.NewReader(append(atLimit, []byte("next frame or visitor bytes")...))
			if err := test.read(r); err != nil {
				t.Fatalf("exact limit rejected: %v", err)
			}
			rest, _ := io.ReadAll(r)
			if string(rest) != "next frame or visitor bytes" {
				t.Fatalf("overconsumed: %q", rest)
			}
			for _, suffix := range []string{"{}", "null", "garbage"} {
				if err := test.read(frame(string(wire[4:]) + suffix)); err == nil {
					t.Fatalf("accepted trailing %q", suffix)
				}
			}
			body := bytes.TrimSpace(wire[4:])
			foreign := string(body[:len(body)-1]) + `,"run_token":"foreign-authority"}`
			if err := test.read(frame(foreign)); err == nil {
				t.Fatal("frame accepted foreign authority")
			}
		})
	}
}

type failingWriter struct {
	call, failAt, consumed int
	failure                error
	short                  bool
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.call++
	if w.call == w.failAt {
		if w.short {
			w.consumed += len(p) - 1
			return len(p) - 1, nil
		}
		return 0, w.failure
	}
	w.consumed += len(p)
	return len(p), nil
}

func TestFrameWritersPropagateErrorsAndShortWrites(t *testing.T) {
	for _, test := range []struct {
		name  string
		write func(io.Writer) error
	}{
		{"control", func(w io.Writer) error {
			return WriteControl(w, Message{Type: HelloAccepted, ProtocolVersion: Version})
		}},
		{"connector-peer", func(w io.Writer) error {
			return WriteConnectorPeerVisitorEntry(w, peerOpeningFixture())
		}},
		{"connector-peer-connectivity", func(w io.Writer) error {
			return WriteConnectorPeerConnectivity(w, connectorPeerConnectivityFixture())
		}},
		{"service-forwarding", func(w io.Writer) error {
			h, _ := ReadServiceForwardingHeader(bytes.NewReader(goldenWire(t, "service-forwarding-header")))
			return WriteServiceForwardingHeader(w, h)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var complete bytes.Buffer
			if err := test.write(&complete); err != nil {
				t.Fatal(err)
			}
			for _, failAt := range []int{1, 2} {
				for _, short := range []bool{false, true} {
					failure := errors.New("writer failure")
					w := &failingWriter{failAt: failAt, failure: failure, short: short}
					want := failure
					if short {
						want = io.ErrShortWrite
					}
					if err := test.write(w); !errors.Is(err, want) || w.call != failAt {
						t.Fatalf("write %d short=%t: %v, calls %d", failAt, short, err, w.call)
					}
					if !short && w.consumed != (failAt-1)*4 {
						t.Fatalf("consumed %d bytes", w.consumed)
					}
					if short {
						wantConsumed := 3
						if failAt == 2 {
							wantConsumed = complete.Len() - 1
						}
						if w.consumed != wantConsumed {
							t.Fatalf("short writer consumed %d, want %d", w.consumed, wantConsumed)
						}
					}
				}
			}
		})
	}
}

func TestStreamWritersAcceptSupportedIdentifierBounds(t *testing.T) {
	h, err := ReadServiceForwardingHeader(bytes.NewReader(goldenWire(t, "service-forwarding-header")))
	if err != nil {
		t.Fatal(err)
	}
	maximum := strings.Repeat("\x01", 256)
	h.PublicService.IngressID = maximum
	h.RelayServiceID, h.RelayID = maximum, maximum
	h.TraceContext = TraceContext{TraceParent: goldenTraceParent}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := WriteServiceForwardingHeader(&out, h); err != nil {
		t.Fatal("supported forwarding identifiers exceeded aggregate cap", err)
	}
	if got, err := ReadServiceForwardingHeader(&out); err != nil || !reflect.DeepEqual(got, h) {
		t.Fatal("maximum forwarding header did not round trip", err)
	}
	h.RelayID += "x"
	if err := WriteServiceForwardingHeader(&out, h); err == nil || out.Len() != 0 {
		t.Fatal("oversized forwarding identifier wrote bytes")
	}
}

func TestFrameWriterRejectsOversizeBeforeWriting(t *testing.T) {
	for _, limit := range []int{MaxHeaderBytes, MaxServiceHeaderBytes} {
		var out bytes.Buffer
		// JSON's two quotes make this one byte larger than the frame cap.
		if err := writeJSONFrame(&out, strings.Repeat("x", limit-1), limit); err == nil || out.Len() != 0 {
			t.Fatal("overcap frame wrote bytes", err, out.Len())
		}
	}
}
