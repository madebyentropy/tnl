package peer

import (
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
)

const (
	qualityWindow  = 16
	qualityMinimum = 4
)

// probes have unique challenges, so a delayed reply cannot be mistaken for a
// faster retransmission. both outstanding work and completed history are bounded.
type pathProbe struct {
	sequence  uint64
	challenge [16]byte
	nonce     [16]byte
	queued    time.Time
	sent      time.Time
}

type qualitySample struct {
	at     time.Time
	rtt    time.Duration
	queue  time.Duration
	missed bool
}

type pathQuality struct {
	probes    [qualityWindow]pathProbe
	samples   [qualityWindow]qualitySample
	next      int
	queueDrop time.Time
}

func (q *pathQuality) record(sample qualitySample) {
	q.samples[q.next] = sample
	q.next = (q.next + 1) % len(q.samples)
}

func (q *pathQuality) expire(now time.Time, timeout time.Duration, stats *PathStats) {
	for i := range q.probes {
		probe := &q.probes[i]
		start := probe.sent
		if start.IsZero() {
			start = probe.queued
		}
		if probe.sequence == 0 || now.Sub(start) < timeout {
			continue
		}
		// a probe that never left the local queue says nothing about network loss.
		if !probe.sent.IsZero() {
			stats.UnansweredProbes++
			q.record(qualitySample{at: now, missed: true})
		}
		*probe = pathProbe{}
	}
}

func (q *pathQuality) score(now time.Time, interval, timeout time.Duration) (time.Duration, bool) {
	var count, replies, missed int
	var total, queue, variation, previous time.Duration
	// read the ring in insertion order; jitter must not compare arbitrary slots.
	for offset := range q.samples {
		sample := q.samples[(q.next+offset)%len(q.samples)]
		if sample.at.IsZero() || now.Sub(sample.at) > qualityWindow*interval+timeout {
			continue
		}
		count++
		if sample.missed {
			missed++
			continue
		}
		if replies > 0 {
			delta := sample.rtt - previous
			if delta < 0 {
				delta = -delta
			}
			variation += delta
		}
		previous = sample.rtt
		total += sample.rtt
		queue += sample.queue
		replies++
	}
	if replies < qualityMinimum {
		return 0, false
	}
	score := (total+queue)/time.Duration(replies) + variation/time.Duration(max(1, replies-1))
	score += timeout * time.Duration(missed) / time.Duration(count)
	if !q.queueDrop.IsZero() && now.Sub(q.queueDrop) <= 3*interval {
		// local queue exhaustion is congestion evidence, never network loss.
		score += max(20*time.Millisecond, interval/4)
	}
	return score, true
}

func (e *Endpoint) healthyLocked(index int, now time.Time) bool {
	if index == Direct {
		return e.directHealthyLocked(now)
	}
	p := e.paths[index]
	if p == nil {
		return false
	}
	p.refreshRevisionLocked()
	return p.alive && !p.failed && now.Sub(p.ack) <= e.config.PathTimeout && p.revision.available()
}

func (e *Endpoint) chooseLocked() { e.chooseAtLocked(time.Now()) }

func (e *Endpoint) chooseAtLocked(now time.Time) {
	// the preference order also gives cold paths a chance to collect evidence.
	preferred := -1
	for _, index := range [...]int{Direct, RelayA, RelayB} {
		if e.healthyLocked(index, now) {
			preferred = index
			break
		}
	}
	if preferred >= 0 {
		if e.config.PathSelection == pathselection.PreferDirect || !e.healthyLocked(e.active, now) {
			e.selectLocked(preferred, now)
			return
		}
		current, mature := e.paths[e.active].quality.score(now, e.config.ProbeInterval, e.config.PathTimeout)
		if !mature {
			e.selectLocked(preferred, now)
			return
		}
		best, score := e.active, current
		for _, index := range [...]int{Direct, RelayA, RelayB} {
			if index == e.active || !e.healthyLocked(index, now) {
				continue
			}
			value, ready := e.paths[index].quality.score(now, e.config.ProbeInterval, e.config.PathTimeout)
			if ready && value < score {
				best, score = index, value
			}
		}
		// ignore small differences and require several probe periods of better
		// evidence. hold-down applies only to quality changes, never failures.
		margin := max(5*time.Millisecond, current/5)
		if best == e.active || current-score < margin {
			e.challenger = -1
			return
		}
		if e.challenger != best {
			e.challenger, e.challengerSince = best, now
			return
		}
		if now.Sub(e.challengerSince) >= 3*e.config.ProbeInterval && now.Sub(e.selectedAt) >= 5*e.config.ProbeInterval {
			e.selectLocked(best, now)
		}
		return
	}
	e.challenger = -1
	// installed relays may carry encrypted data while their probes recover.
	// direct is never a speculative fallback or evidence of relay authority.
	for _, index := range [...]int{RelayA, RelayB} {
		p := e.paths[index]
		if p == nil || p.failed {
			continue
		}
		p.refreshRevisionLocked()
		if p.revision.available() {
			e.selectLocked(index, now)
			return
		}
	}
	if e.active == Direct {
		e.selectLocked(RelayA, now)
	}
}

func (e *Endpoint) selectLocked(index int, now time.Time) {
	if e.active != index {
		e.active, e.selectedAt = index, now
	}
	e.challenger = -1
}
