package serviceaudit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestDeliveryDiagnosticRetainsFirstFailureAcrossShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		notifications, attempts := 0, 0
		q, err := NewQueue(t.Context(), QueueConfig{
			BatchSize: 1,
			Report: func(ctx context.Context, _ Batch) error {
				attempts++
				RecordReportRequest(ctx, 84_409)
				if attempts == 1 {
					RecordReportFetch(ctx, false, true)
					return errors.New("never-log-private-request-or-token")
				}
				RecordReportFetch(ctx, true, false)
				<-ctx.Done()
				return ctx.Err()
			},
			ObserveFailure: func(value DeliveryDiagnostic) {
				notifications++
				value.FirstFailure.Stage = "observer-owned"
				*value.FirstFailure.HostFetchInvoked = true
				panic("never-log-private-observer")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		q.Observe(observation())
		if err := q.Close(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("existing shutdown deadline changed", err)
		}
		value := q.Diagnostic()
		if notifications != 1 || value.Attempts != 2 || value.Retries != 1 || value.Dropped != 1 || value.Delivered != 0 || value.PendingEvents != 0 || value.PendingBytes != 0 {
			t.Fatal("incorrect bounded delivery accounting", value)
		}
		if value.FirstFailure.Stage != "body_limit" || value.FirstFailure.Result != "error" || value.FirstFailure.BodyBytes != 84_409 || *value.FirstFailure.HostFetchInvoked {
			t.Fatal("first cause was replaced by observer or shutdown", value.FirstFailure)
		}
		if value.LastFailure.Result != "canceled" || !*value.LastFailure.HostFetchInvoked {
			t.Fatal("shutdown cancellation was not recorded separately", value.LastFailure)
		}
		wire, err := json.Marshal(value)
		if err != nil || strings.Contains(string(wire), "private") || strings.Contains(string(wire), "observer-owned") {
			t.Fatal("unsafe delivery metadata")
		}
		value.FirstFailure.Stage = "changed"
		if q.Diagnostic().FirstFailure.Stage != "body_limit" {
			t.Fatal("snapshot changed queue history")
		}
	})
}

func TestDeliveryDiagnosticCountsRecoveryAndNeverCopiesUnknownLabels(t *testing.T) {
	q, err := NewQueue(t.Context(), QueueConfig{
		BatchSize: 1, RetryMin: time.Millisecond, RetryMax: time.Millisecond,
		Report: func(ctx context.Context, _ Batch) error {
			RecordReportRequest(ctx, MaxPayloadBytes+123)
			RecordReportStatus(ctx, 200)
			RecordReportResult(ctx, "never-log-secret")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	q.Observe(observation())
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	value := q.Diagnostic()
	if value.Attempts != 1 || value.Delivered != 1 || value.Dropped != 0 || value.FirstFailure != nil || value.Last.Result != "ok" || value.Last.HTTPStatus != 200 || value.Last.BodyBytes != MaxPayloadBytes+123 || value.Last.HostFetchInvoked != nil {
		t.Fatal("incorrect successful native report", value)
	}
}

func TestDeliveryDiagnosticRetainsRecoveredFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts, notifications := 0, 0
		q, err := NewQueue(t.Context(), QueueConfig{
			Report: func(context.Context, Batch) error {
				attempts++
				if attempts == 1 {
					return syscall.ECONNRESET
				}
				return nil
			},
			ObserveFailure: func(DeliveryDiagnostic) { notifications++ },
		})
		if err != nil {
			t.Fatal(err)
		}
		q.Observe(observation())
		if err := q.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		value := q.Diagnostic()
		if value.Attempts != 2 || value.Retries != 1 || value.Delivered != 1 || value.Dropped != 0 || notifications != 1 ||
			value.FirstFailure.Number != 1 || value.LastFailure.Number != 1 || value.Last.Number != 2 || value.Last.Result != "ok" {
			t.Fatal("recovery erased the original failed attempt", value)
		}
	})
}
