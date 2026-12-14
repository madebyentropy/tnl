package ingress

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"go.opentelemetry.io/otel/trace"
)

// VisitorError preserves diagnostic scope without treating a rejected candidate
// as a selected or admitted run. all original result causes remain unwrap-able.
type VisitorError struct {
	service, run, visitor      string
	number                     uint64
	candidate                  string
	candidateNumber            uint64
	admitted                   bool
	phase, denial              string
	operation, copyResult      error
	cleanup, result            error
	guard                      error
	copyMethodsObserved        bool
	elapsed                    time.Duration
	setupDeadline              time.Time
	deadlineKind               string
	hello                      [16]byte
	previous                   []RelayAttempt
	last                       RelayAttempt
	span                       trace.SpanContext
	ingressRun                 string
	sent, returned             int64
	lastProgress, closeTrigger string
	peerPackets                *PeerPacketStats
}

// PeerPacketStats is a detached completion-time observation, not per-visitor
// accounting. socket drops are shared by every peer using that socket.
type PeerPacketStats struct {
	peer.PacketStats
	Socket peer.SocketStats
}

func (e *VisitorError) PeerPackets() (PeerPacketStats, bool) {
	if e.peerPackets == nil {
		return PeerPacketStats{}, false
	}
	return *e.peerPackets, true
}

// RelayAttempt describes one actual opening, including a failed preferred relay
// before fallback. duration excludes later copying and teardown.
type RelayAttempt struct {
	RelayID, RelayRunID, PublisherConnectionID string
	Slot                                       int
	AssignmentRevision                         int64
	Elapsed, Budget                            time.Duration
	Step                                       string
	Committed                                  bool
	Err                                        error
	PeerAdmission                              PeerAdmissionTimings
}

// PeerAdmissionTimings separates shared-peer setup waits. stream opening includes
// the publisher's introduction acknowledgments and any failed-opening cleanup.
type PeerAdmissionTimings struct {
	Gate, Reservation, Streams time.Duration
	// the inner-stream total also includes deadlines, cancellation joins and
	// failed-opening cleanup; these three fields measure only wire operations.
	Create, Introduction, Acceptance time.Duration
}

func (e *VisitorError) ClientHelloID() [16]byte         { return e.hello }
func (e *VisitorError) SpanContext() trace.SpanContext  { return e.span }
func (e *VisitorError) IngressRunID() string            { return e.ingressRun }
func (e *VisitorError) Forwarded() (int64, int64)       { return e.sent, e.returned }
func (e *VisitorError) CloseProgress() (string, string) { return e.lastProgress, e.closeTrigger }
func (e *VisitorError) RelayAttempts() []RelayAttempt {
	if e.last.Step == "" {
		return nil
	}
	attempts := make([]RelayAttempt, len(e.previous)+1)
	copy(attempts, e.previous)
	attempts[len(e.previous)] = e.last
	return attempts
}

func (*VisitorError) Error() string      { return "ingress: visitor connection failed" }
func (e *VisitorError) GoString() string { return e.Error() }
func (e *VisitorError) Unwrap() error    { return e.result }

func (e *VisitorError) ForwardingScope() (service, run, visitor string, number uint64) {
	return e.service, e.run, e.visitor, e.number
}

func (e *VisitorError) ForwardingCandidate() (run string, number uint64) {
	return e.candidate, e.candidateNumber
}

func (e *VisitorError) ForwardingAdmitted() bool            { return e.admitted }
func (e *VisitorError) ForwardingPhase() string             { return e.phase }
func (e *VisitorError) ForwardingDenialReason() string      { return e.denial }
func (e *VisitorError) ForwardingOperation() error          { return e.operation }
func (e *VisitorError) ForwardingCopyResult() error         { return e.copyResult }
func (e *VisitorError) ForwardingCleanup() error            { return e.cleanup }
func (e *VisitorError) ForwardingGuard() error              { return e.guard }
func (e *VisitorError) ForwardingElapsed() time.Duration    { return e.elapsed }
func (e *VisitorError) ForwardingCopyMethodsObserved() bool { return e.copyMethodsObserved }
func (e *VisitorError) ForwardingDeadline() (string, time.Time) {
	return e.deadlineKind, e.setupDeadline
}

// one accepted connection owns this diagnostic carrier through physical release.
// concurrent capacity and routing stops write only their atomic flags. none
// of these values is read by authorization, selection, metering or policy.
type visitorDiagnostic struct {
	VisitorError
	started        time.Time
	admitted       atomic.Bool
	routingStopped atomic.Bool
	peerAdmission  PeerAdmissionTimings
	packets        *peer.Endpoint
	socket         *peer.Socket
}

func newVisitorDiagnostic() *visitorDiagnostic {
	return &visitorDiagnostic{VisitorError: VisitorError{phase: "inspection"}, started: time.Now()}
}

type visitorDiagnosticKey struct{}

func visitorDiagnosticFrom(ctx context.Context) *visitorDiagnostic {
	value, _ := ctx.Value(visitorDiagnosticKey{}).(*visitorDiagnostic)
	return value
}

func (d *visitorDiagnostic) finish(operation, release error) error {
	if operation == nil && release == nil {
		return nil
	}
	result := d.VisitorError
	result.elapsed = time.Since(d.started)
	result.peerPackets = d.samplePeerPackets()
	result.operation, result.result = operation, errors.Join(operation, release)
	result.cleanup = errors.Join(result.cleanup, release)
	result.admitted = d.admitted.Load()
	return &result
}

func (d *visitorDiagnostic) samplePeerPackets() *PeerPacketStats {
	if d.packets == nil {
		return nil
	}
	stats := &PeerPacketStats{PacketStats: d.packets.PacketStats()}
	if d.socket != nil {
		stats.Socket = d.socket.Stats()
	}
	return stats
}
