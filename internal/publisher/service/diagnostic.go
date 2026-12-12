package service

import (
	"context"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
)

// Diagnostic is an observation-only projection. it contains no error handles,
// requests, addresses, certificates, credentials, or provider-authored text.
type Diagnostic struct {
	Kind                  string                           `json:"kind"`
	Phase                 string                           `json:"phase"`
	Result                string                           `json:"result"`
	NativeCode            string                           `json:"nativeCode,omitempty"`
	RunID                 string                           `json:"runID,omitempty"`
	VisitorConnectionID   string                           `json:"visitorConnectionID,omitempty"`
	PublisherConnectionID string                           `json:"publisherConnectionID,omitempty"`
	RelayRunID            string                           `json:"relayRunID,omitempty"`
	IngressRunID          string                           `json:"ingressRunID,omitempty"`
	Sequence              uint64                           `json:"sequence"`
	AtUnixMS              int64                            `json:"atUnixMS"`
	ElapsedMS             int64                            `json:"elapsedMS"`
	ShutdownDeadlineMS    int64                            `json:"shutdownDeadlineMS,omitempty"`
	Suppressed            int64                            `json:"suppressed"`
	Sampled               bool                             `json:"sampled,omitempty"`
	TLSCompleted          bool                             `json:"tlsCompleted"`
	HTTPRequestReceived   bool                             `json:"httpRequestReceived"`
	CapacityRequested     bool                             `json:"capacityRequested"`
	CapacityAcknowledged  bool                             `json:"capacityAcknowledged"`
	Audit                 *serviceaudit.DeliveryDiagnostic `json:"audit,omitempty"`
}

type diagnosticKey struct{}

type diagnosticSink struct {
	observe      func(Diagnostic)
	budget       *operatorlog.Budget
	sampleBudget *operatorlog.Budget
	started      time.Time
	mu           sync.Mutex
	run          string
	next         uint64
}

func newDiagnosticSink(observe func(Diagnostic)) *diagnosticSink {
	return &diagnosticSink{observe: observe, budget: operatorlog.NewBudget(1, 8), sampleBudget: operatorlog.NewBudget(1, 2), started: time.Now()}
}

func (s *diagnosticSink) bind(run string) {
	s.mu.Lock()
	s.run = run
	s.mu.Unlock()
}

func (s *diagnosticSink) emit(ctx context.Context, value Diagnostic) {
	if s == nil || s.observe == nil {
		return
	}
	if value.Kind == "visitor" {
		budget := s.budget
		if value.Sampled && value.Result == "ok" {
			budget = s.sampleBudget
		}
		suppressed, allowed := budget.Take(ctx, observability.PublisherVisitorClose)
		if !allowed {
			return
		}
		value.Suppressed = suppressed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	value.Sequence = s.next
	if value.RunID == "" {
		value.RunID = s.run
	}
	value.AtUnixMS = time.Now().UnixMilli()
	if value.Kind == "lifecycle" {
		value.ElapsedMS = time.Since(s.started).Milliseconds()
	}
	// observers must return promptly. an observation panic cannot change serving
	// or cleanup; portable hosts enqueue into their own bounded delivery queue.
	func() {
		defer func() { _ = recover() }()
		s.observe(value)
	}()
}

func (s *diagnosticSink) phase(ctx context.Context, phase string, until time.Time) {
	value := Diagnostic{Kind: "lifecycle", Phase: phase, Result: "pending"}
	if !until.IsZero() {
		value.ShutdownDeadlineMS = until.UnixMilli()
	}
	s.emit(ctx, value)
}

func (s *diagnosticSink) finish(ctx context.Context, phase string, err error) {
	s.emit(ctx, Diagnostic{Kind: "lifecycle", Phase: phase, Result: operatorlog.CauseClass(err), NativeCode: operatorlog.NativeCode(err)})
}
