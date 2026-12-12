package ingress

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

type recoveryControl interface {
	ObserveRecovery(context.Context, ingressv1.ServiceRunReference, string, uint64, time.Time, []byte) (ingressv1.ServiceRecoveryObservation, error)
}

// a retained visitor can outlive several losses. read the current episode after
// each successful write, without changing its original admission or source proof.
// the copy owns this callback, so no worker or mutable visitor snapshot is needed.
func (s *Server) visitorRecoveryObserver(selected selectedServiceRun, lease ingressv1.IngressLease, proxy []byte) func(int64) {
	ref := ingressv1.ServiceRunReference{ServiceId: selected.serviceID, ServiceRunId: selected.runID, RunNumber: selected.number}
	var lastEpisode uint64
	return func(size int64) {
		if size <= 0 {
			return
		}
		now := time.Now()
		current, err := s.lease(now)
		if err != nil || !samePrivateLease(current, lease) {
			return
		}
		episode, at := s.services.recoveryEpisode(current, ref, now)
		var evidence []byte
		if selected.access == httpRequestAccess {
			evidence = proxy
		} else if episode == 0 && selected.recoveryEpisodeID != nil && *selected.recoveryEpisodeID > 0 {
			episode, at = uint64(*selected.recoveryEpisodeID), now
		}
		if episode == 0 || episode <= lastEpisode {
			return
		}
		lastEpisode = episode
		s.config.ObserveRecovery(ref, selected.visitorID, episode, at.UTC(), evidence)
	}
}

func (r *ServiceRouting) recoveryEpisode(lease ingressv1.IngressLease, ref ingressv1.ServiceRunReference, now time.Time) (uint64, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	route := r.runs[ref.ServiceRunId]
	if r.closed || !samePrivateLease(r.lease, lease) || lease.Draining || !lease.ServingUntil.After(now) ||
		route == nil || route.run.ServiceId != ref.ServiceId || route.run.RunNumber != ref.RunNumber ||
		!route.until.After(now) || route.run.RecoveryEpisodeId == nil || *route.run.RecoveryEpisodeId <= 0 {
		return 0, time.Time{}
	}
	return uint64(*route.run.RecoveryEpisodeId), route.authorityTime(now)
}

type RecoveryObserver interface {
	AddRecoveryPending(int)
	ObserveRecoveryAttempt(observability.RecoveryAttemptOutcome)
}

// RecoveryReporter retries first-public-byte observations until control
// durably completes the corresponding recovery episode.
type RecoveryReporter struct {
	ctx     context.Context
	cancel  context.CancelFunc
	control recoveryControl
	retry   time.Duration
	report  func(error)

	mu       sync.Mutex
	pending  map[uint64]struct{}
	closed   bool
	active   sync.WaitGroup
	observer RecoveryObserver
}

// SetObserver configures process-local metrics before observations begin.
func (r *RecoveryReporter) SetObserver(observer RecoveryObserver) { r.observer = observer }

func NewRecoveryReporter(
	ctx context.Context,
	control recoveryControl,
	retry time.Duration,
	report func(error),
) (*RecoveryReporter, error) {
	if retry < 0 {
		return nil, errors.New("ingress: recovery retry interval cannot be negative")
	}
	if retry == 0 {
		retry = time.Second
	}
	if report == nil {
		report = func(error) {}
	}
	ctx, cancel := context.WithCancel(ctx)
	return &RecoveryReporter{
		ctx: ctx, cancel: cancel, control: control, retry: retry, report: report, pending: make(map[uint64]struct{}),
	}, nil
}

func (r *RecoveryReporter) Observe(run ingressv1.ServiceRunReference, visitor string, recoveryEpisodeID uint64, observedAt time.Time, sourceEvidence []byte) {
	if r == nil || r.control == nil || recoveryEpisodeID == 0 || len(sourceEvidence) > 2048 {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if _, exists := r.pending[recoveryEpisodeID]; exists {
		r.mu.Unlock()
		return
	}
	r.pending[recoveryEpisodeID] = struct{}{}
	if r.observer != nil {
		r.observer.AddRecoveryPending(1)
	}
	r.active.Add(1)
	sourceEvidence = bytes.Clone(sourceEvidence)
	r.mu.Unlock()
	go func() {
		defer r.active.Done()
		defer func() {
			r.mu.Lock()
			delete(r.pending, recoveryEpisodeID)
			if r.observer != nil {
				r.observer.AddRecoveryPending(-1)
			}
			r.mu.Unlock()
		}()
		for {
			if _, err := r.control.ObserveRecovery(r.ctx, run, visitor, recoveryEpisodeID, observedAt, sourceEvidence); err == nil {
				if r.observer != nil {
					r.observer.ObserveRecoveryAttempt("success")
				}
				return
			} else {
				var problem *ControlProblemError
				if errors.As(err, &problem) && problem.Status == http.StatusConflict && problem.Problem != nil &&
					(problem.Problem.Code == ingressv1.RecoveryEpisodeStale || problem.Problem.Code == ingressv1.IngressLeaseStale) {
					if r.observer != nil {
						r.observer.ObserveRecoveryAttempt("stale")
					}
					return
				}
				if r.observer != nil {
					outcome := observability.RecoveryAttemptRetry
					if r.ctx.Err() != nil {
						outcome = observability.RecoveryAttemptCanceled
					}
					r.observer.ObserveRecoveryAttempt(outcome)
				}
				if r.ctx.Err() == nil {
					r.report(err)
				}
			}
			timer := time.NewTimer(r.retry)
			select {
			case <-r.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
}

func (r *RecoveryReporter) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	done := make(chan struct{})
	go func() {
		r.active.Wait()
		close(done)
	}()
	select {
	case <-done:
		r.cancel()
		return nil
	case <-ctx.Done():
		r.cancel()
		<-done
		return context.Cause(ctx)
	}
}
