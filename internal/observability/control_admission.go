package observability

import (
	"context"
	"time"
)

type ControlAdmissionKind uint8

const (
	ControlAdmissionPrepare ControlAdmissionKind = iota + 1
	ControlAdmissionStart
	ControlAdmissionRegister
	ControlAdmissionClose
	ControlAdmissionAudit
	ControlAdmissionRenew
	ControlAdmissionRevoke
)

func (kind ControlAdmissionKind) operation() operationName {
	return operationName(enumString([]string{"", "prepare", "start", "register", "close", "audit", "renew", "revoke"}, int(kind)))
}

type ControlAdmissionOutcome uint8

const (
	ControlAdmissionAdmitted ControlAdmissionOutcome = iota + 1
	ControlAdmissionFull
	ControlAdmissionCanceled
	ControlAdmissionTimeout
)

func (m *Metrics) ObserveControlAdmissionContext(ctx context.Context, kind ControlAdmissionKind, outcome ControlAdmissionOutcome, elapsed time.Duration) {
	if m == nil || kind.operation() == "" {
		return
	}
	var result Outcome
	switch outcome {
	case ControlAdmissionAdmitted:
		result = Success
	case ControlAdmissionFull:
		result = Rejected
	case ControlAdmissionCanceled:
		result = Canceled
	case ControlAdmissionTimeout:
		result = Timeout
	default:
		return
	}
	m.controlAdmission.With(Operation.Dimension(kind.operation()), OutcomeKey.Dimension(result)).ObserveContext(ctx, elapsed.Seconds())
}
