package serviceaudit

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ReportDiagnostic contains only counts and fixed result labels, never audit
// observations, credentials, URLs, response bodies or underlying error text.
type ReportDiagnostic struct {
	Number           uint64 `json:"number"`
	BatchAttempt     int    `json:"batchAttempt"`
	Events           int    `json:"events"`
	BodyBytes        int64  `json:"bodyBytes,omitempty"`
	HTTPStatus       int    `json:"httpStatus,omitempty"`
	HostFetchInvoked *bool  `json:"hostFetchInvoked,omitempty"`
	Stage            string `json:"stage"`
	Result           string `json:"result"`
	ElapsedMS        int64  `json:"elapsedMS"`
}

type DeliveryDiagnostic struct {
	Attempts      uint64            `json:"attempts"`
	Retries       uint64            `json:"retries"`
	Delivered     uint64            `json:"delivered"`
	Dropped       uint64            `json:"dropped"`
	PendingEvents int               `json:"pendingEvents"`
	PendingBytes  int               `json:"pendingBytes"`
	FirstFailure  *ReportDiagnostic `json:"firstFailure,omitempty"`
	LastFailure   *ReportDiagnostic `json:"lastFailure,omitempty"`
	Last          *ReportDiagnostic `json:"last,omitempty"`
}

type reportDiagnosticKey struct{}
type reportDiagnostic struct {
	mu sync.Mutex
	ReportDiagnostic
}

// RecordReportRequest observes the generated request's actual encoded length.
// pending queue bytes are a separate estimate and must not stand in for it.
func RecordReportRequest(ctx context.Context, bytes int64) {
	updateReport(ctx, func(d *ReportDiagnostic) {
		if bytes >= 0 && bytes <= 1<<53-1 {
			d.BodyBytes = bytes
		}
		d.Stage = "request"
	})
}

func RecordReportStatus(ctx context.Context, status int) {
	updateReport(ctx, func(d *ReportDiagnostic) {
		if status >= 100 && status <= 599 {
			d.HTTPStatus = status
			d.Stage = "response"
		}
	})
}

// RecordReportFetch is used only by the portable transport. nil on native
// reports means unknown/not applicable, not that a native request never ran.
func RecordReportFetch(ctx context.Context, invoked bool, bodyLimit bool) {
	updateReport(ctx, func(d *ReportDiagnostic) {
		d.HostFetchInvoked = new(invoked)
		if bodyLimit {
			d.Stage = "body_limit"
		} else if invoked {
			d.Stage = "host_fetch"
		}
	})
}

func RecordReportResult(ctx context.Context, result string) {
	switch result {
	case "ok", "deadline", "reset", "canceled", "timeout", "closed", "eof", "error", "rejected", "invalid_ack":
		updateReport(ctx, func(d *ReportDiagnostic) { d.Result = result })
	}
}

func updateReport(ctx context.Context, update func(*ReportDiagnostic)) {
	if d, ok := ctx.Value(reportDiagnosticKey{}).(*reportDiagnostic); ok {
		d.mu.Lock()
		update(&d.ReportDiagnostic)
		d.mu.Unlock()
	}
}

func reportResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrRejected):
		return "rejected"
	default:
		return "error"
	}
}

func (q *Queue) Diagnostic() DeliveryDiagnostic {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.diagnosticLocked()
}

func (q *Queue) diagnosticLocked() DeliveryDiagnostic {
	value := q.diagnostic
	value.PendingEvents, value.PendingBytes = len(q.items), q.bytes
	// return independent values; an observer cannot change the retained summary.
	value.FirstFailure = cloneReport(value.FirstFailure)
	value.LastFailure = cloneReport(value.LastFailure)
	value.Last = cloneReport(value.Last)
	return value
}

func cloneReport(value *ReportDiagnostic) *ReportDiagnostic {
	if value == nil {
		return nil
	}
	copy := *value
	if copy.HostFetchInvoked != nil {
		copy.HostFetchInvoked = new(*copy.HostFetchInvoked)
	}
	return &copy
}

func (q *Queue) report(ctx context.Context, batch Batch, attempt int) error {
	began := time.Now()
	d := &reportDiagnostic{ReportDiagnostic: ReportDiagnostic{BatchAttempt: attempt, Events: len(batch.Events), Stage: "report"}}
	err := q.config.Report(context.WithValue(ctx, reportDiagnosticKey{}, d), batch)
	d.mu.Lock()
	value := d.ReportDiagnostic
	d.mu.Unlock()
	if value.Result == "" {
		value.Result = reportResult(err)
	}
	value.ElapsedMS = time.Since(began).Milliseconds()
	q.mu.Lock()
	q.diagnostic.Attempts++
	value.Number = q.diagnostic.Attempts
	q.diagnostic.Last = &value
	first := err != nil && q.diagnostic.FirstFailure == nil
	if err != nil {
		q.diagnostic.LastFailure = &value
		if first {
			q.diagnostic.FirstFailure = &value
		}
	}
	var snapshot DeliveryDiagnostic
	if first && q.config.ObserveFailure != nil {
		snapshot = q.diagnosticLocked()
	}
	q.mu.Unlock()
	if first && q.config.ObserveFailure != nil {
		// a diagnostic observer cannot replace the report or cleanup result.
		func() {
			defer func() { _ = recover() }()
			q.config.ObserveFailure(snapshot)
		}()
	}
	return err
}
