package tunnelv1

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestNetworkPathDiagnosticsAreOptionalAndExtensible(t *testing.T) {
	for _, diagnostic := range []string{
		`{"version":1,"ingress_region":"aws:us-east-1","relay_region":"aws:us-west-1"}`,
		`{"version":99,"ingress_region":"aws:us-east-1","relay_region":"aws:us-west-1","future":{"transport":"new"}}`,
		`{"ingress_region":"aws:us-east-1","relay_region":"aws:us-west-1","extra":true}`,
	} {
		header := publicServiceAdmissionFixture()
		wire, _ := json.Marshal(header)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(wire, &fields)
		fields["network_path"] = json.RawMessage(diagnostic)
		wire, _ = json.Marshal(fields)
		reader := frame(string(wire))
		got, err := ReadServiceForwardingHeader(reader)
		if err != nil || got.NetworkPath == nil || got.NetworkPath.IngressRegion != "aws:us-east-1" ||
			got.NetworkPath.RelayRegion != "aws:us-west-1" {
			t.Fatal("descriptive extensions rejected or lost", got.NetworkPath, err)
		}
		if !SameServiceStream(header, got) {
			t.Fatal("diagnostic metadata changed the capacity authorization identity")
		}
		// an extension cannot make an invalid assignment authoritative.
		fields["connection_assignment_revision"] = json.RawMessage("0")
		wire, _ = json.Marshal(fields)
		if _, err := ReadServiceForwardingHeader(frame(string(wire))); err == nil {
			t.Fatal("diagnostics bypassed admission validation")
		}
	}
	for _, diagnostic := range []string{`null`, `{}`, `[]`, `"future"`, `{"ingress_region":42,"relay_region":null,"version":"future"}`} {
		var path ServiceNetworkPath
		if err := json.Unmarshal([]byte(diagnostic), &path); err != nil || path != (ServiceNetworkPath{}) {
			t.Fatal("unknown diagnostic shape changed admission", path, err)
		}
	}
}

func TestNetworkPathFrameKeepsItsBoundAndFollowingBytes(t *testing.T) {
	header := publicServiceAdmissionFixture()
	header.NetworkPath = &ServiceNetworkPath{Version: 1, IngressRegion: "aws:us-east-1", RelayRegion: "aws:us-west-1"}
	var wire bytes.Buffer
	if err := WriteServiceForwardingHeader(&wire, header); err != nil {
		t.Fatal(err)
	}
	payload := []byte{0x16, 0x03, 0x01, 1, 2, 3}
	wire.Write(payload)
	got, err := ReadServiceForwardingHeader(&wire)
	remaining, readErr := io.ReadAll(&wire)
	if err != nil || readErr != nil || *got.NetworkPath != *header.NetworkPath || !bytes.Equal(payload, remaining) {
		t.Fatal("network metadata consumed application bytes", err, readErr)
	}
	header.NetworkPath.RelayRegion = strings.Repeat("x", MaxServiceHeaderBytes)
	if err := WriteServiceForwardingHeader(io.Discard, header); err == nil {
		t.Fatal("diagnostics escaped the existing frame budget")
	}
}
