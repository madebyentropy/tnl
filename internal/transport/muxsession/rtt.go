package muxsession

import (
	"sync"
	"time"
)

const RTTMaxAge = time.Minute

const rttObservationInterval = time.Second

type RTTSample struct {
	Duration   time.Duration
	ObservedAt time.Time
}

// RTTReporter reads the transport's existing estimator without sending a probe.
type RTTReporter interface{ RTT() RTTSample }

// MeasuredSession carries an explicit RTT source from transport construction.
type MeasuredSession interface {
	Session
	RTTReporter
}

// neither transport exposes a sample timestamp. a changed estimate proves an
// update since the previous read, whose time is a conservative freshness bound.
// constructors establish the baseline before tunnel authentication. the session
// samples independently of visitors so the previous read stays recent after idle.
// unchanged estimates still expire; reading alone never renews a measurement.
type rttObservation struct {
	mu                 sync.Mutex
	last, smooth       time.Duration
	readAt, observedAt time.Time
}

// the session owns and joins this worker. it only reads the existing transport
// estimator; it sends no additional network probes.
func (o *rttObservation) watch(done <-chan struct{}, estimate func() (time.Duration, time.Duration)) <-chan struct{} {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(rttObservationInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				o.read(estimate)
			}
		}
	}()
	return finished
}

func (o *rttObservation) read(estimate func() (time.Duration, time.Duration)) RTTSample {
	o.mu.Lock()
	defer o.mu.Unlock()
	// serialize the estimate reads as well as their bookkeeping. the lower
	// freshness bound must precede the read, even for concurrent HTTP requests.
	now := time.Now()
	last, smooth := estimate()
	return o.sample(last, smooth, now)
}

// the caller serializes estimate reads and updates under mu.
func (o *rttObservation) sample(last, smooth time.Duration, now time.Time) RTTSample {
	if last != o.last || smooth != o.smooth {
		o.observedAt = o.readAt
	}
	o.last, o.smooth, o.readAt = last, smooth, now
	if last <= 0 || smooth <= 0 || o.observedAt.IsZero() || now.Sub(o.observedAt) > RTTMaxAge {
		return RTTSample{}
	}
	return RTTSample{Duration: smooth, ObservedAt: o.observedAt}
}

func (s *quicSession) RTT() RTTSample {
	if s.Err() != nil {
		return RTTSample{}
	}
	return s.rtt.read(s.rttEstimate)
}

func (s *quicSession) rttEstimate() (time.Duration, time.Duration) {
	stats := s.connection.ConnectionStats()
	return stats.LatestRTT, stats.SmoothedRTT
}

func (s *yamuxSession) RTT() RTTSample {
	if s.Err() != nil {
		return RTTSample{}
	}
	return s.rtt.read(s.rttEstimate)
}

func (s *yamuxSession) rttEstimate() (time.Duration, time.Duration) {
	value := s.session.RTT()
	return value, value
}
