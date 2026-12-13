// Package releasedforwarding preserves the released public-forwarding decoder
// boundary for mixed-version tests. it is not a production protocol adapter.
package releasedforwarding

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// Session applies v0.2.0-rc.10's framing and decoder before the current ordinary
// forwarding owner. SkipControl preserves the unchanged accepted hello. Publisher
// selects service_stream_dispatch.go's classifier; relay uses session.go's
// readServiceForwardingStream rejection. neither sends a new capability reply.
//
// the fixture keeps the released zero-frame, unknown-header and ordinary-header
// branches, including their different rejection behavior. unrelated connector
// introductions, capacity streams and queue scheduling are outside this fixture.
type Session struct {
	muxsession.Session
	SkipControl     bool
	Publisher       bool
	Probes          atomic.Int32
	Ordinary        atomic.Int32
	controlAccepted atomic.Bool
}

func (s *Session) AcceptStream(ctx context.Context) (muxsession.Stream, error) {
	if s.SkipControl && s.controlAccepted.CompareAndSwap(false, true) {
		return s.Session.AcceptStream(ctx)
	}
	for {
		stream, err := s.Session.AcceptStream(ctx)
		if err != nil {
			return nil, err
		}
		forward, err := s.classify(stream)
		if forward != nil {
			return forward, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (s *Session) classify(stream muxsession.Stream) (muxsession.Stream, error) {
	keep := false
	defer func() {
		if !keep {
			_ = stream.Close()
		}
	}()
	if err := stream.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, err
	}
	var prefix [4]byte
	if _, err := io.ReadFull(stream, prefix[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 {
		s.Probes.Add(1)
		// copied from the released dispatcher's n == 0 branch. the released
		// relay's header decoder rejects the same frame with the same reply.
		return nil, tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.InvalidMessage})
	}
	if n > 8<<10 {
		return nil, errors.New("released forwarding header exceeds limit")
	}
	frame := make([]byte, 4+int(n))
	copy(frame, prefix[:])
	if _, err := io.ReadFull(stream, frame[4:]); err != nil {
		return nil, err
	}
	var header headerRC10
	decoder := json.NewDecoder(bytes.NewReader(frame[4:]))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&header)
	if err == nil {
		err = decoder.Decode(&struct{}{})
		if errors.Is(err, io.EOF) {
			err = nil
		} else if err == nil {
			err = errors.New("trailing JSON value")
		}
	}
	if err != nil || header.Kind != tunnelv1.ServiceForwardingStream {
		if !s.Publisher {
			return nil, tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.InvalidMessage})
		}
		// the released dispatcher closes an unknown header without replying.
		return nil, nil
	}
	// retained fields use unchanged validation in the ordinary serving owner.
	// validation cannot make a new field pass the frozen decoder above.
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	s.Ordinary.Add(1)
	keep = true
	return &prefixed{Stream: stream, prefix: bytes.NewReader(frame)}, nil
}

type prefixed struct {
	muxsession.Stream
	prefix *bytes.Reader
}

func (s *prefixed) Read(p []byte) (int, error) {
	if s.prefix.Len() != 0 {
		return s.prefix.Read(p)
	}
	return s.Stream.Read(p)
}

// fields frozen from v0.2.0-rc.10:pkg/protocol/tunnelv1/service_forwarding.go
// and network_path.go. the latter accepts arbitrary optional diagnostic JSON;
// the authoritative header has no peer field.
type headerRC10 struct {
	TraceContext                 tunnelv1.TraceContext            `json:"trace_context"`
	ProtocolVersion              uint32                           `json:"protocol_version"`
	Kind                         tunnelv1.StreamKind              `json:"kind"`
	ServiceID                    string                           `json:"service_id"`
	ServiceRunID                 string                           `json:"service_run_id"`
	PublicService                *tunnelv1.PublicServiceAdmission `json:"public_service"`
	SourceIP                     string                           `json:"source_ip"`
	RunNumber                    uint64                           `json:"run_number"`
	VisitorConnectionID          string                           `json:"visitor_connection_id"`
	PublisherConnectionID        string                           `json:"publisher_connection_id"`
	ConnectionAssignmentRevision uint64                           `json:"connection_assignment_revision"`
	ExpiresAt                    time.Time                        `json:"expires_at"`
	NetworkPath                  json.RawMessage                  `json:"network_path"`
	ConnectionSlot               uint8                            `json:"connection_slot"`
	RelayServiceID               string                           `json:"relay_service_id"`
	RelayID                      string                           `json:"relay_id"`
	RelayRunID                   string                           `json:"relay_run_id"`
	RelayLeaseRevision           uint64                           `json:"relay_lease_revision"`
	ServingUntil                 time.Time                        `json:"serving_until"`
}
