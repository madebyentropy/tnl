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
	at         time.Time // reply or expiry, for aging the window
	rtt        time.Duration
	queue      time.Duration
	missedSend time.Time // nonzero only for an unanswered probe
}

type pathQuality struct {
	probes     [qualityWindow]pathProbe
	samples    [qualityWindow]qualitySample
	next       int
	pressure   queuePressure
	peerProbed bool
}

// on overflow, time one queue's worth of departures. later drops must not
// restart the clock, and a busy queue need not become empty to show progress.
type queuePressure struct {
	started, drained time.Time
	remaining        int
	delay            time.Duration
}

func (q *queuePressure) drop(now time.Time, capacity int) {
	if q.remaining == 0 {
		q.started, q.remaining = now, capacity
	}
}

func (q *queuePressure) dequeue() {
	if q.remaining == 0 {
		return
	}
	q.remaining--
	if q.remaining == 0 {
		q.drained = time.Now()
		q.delay = q.drained.Sub(q.started)
	}
}

func (q *queuePressure) cost(now time.Time, interval time.Duration) time.Duration {
	var delay time.Duration
	// a completed burst informs one probe period. a switch needs sustained
	// evidence across several periods. a stalled sender keeps accruing delay.
	if !q.drained.IsZero() && now.Sub(q.drained) < interval {
		delay = q.delay
	}
	if q.remaining != 0 {
		delay = max(delay, now.Sub(q.started))
	}
	return delay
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
			// newer probes can already have returned by the time this one expires.
			q.record(qualitySample{at: now, missedSend: probe.sent})
		}
		*probe = pathProbe{}
	}
}

type qualityScore struct {
	window time.Duration
	recent time.Duration
}

// require a fresh set of replies to probes sent after the lost one. a late
// reply to an older probe cannot establish recovery, even if it arrived last.
func (q *pathQuality) recoveredAfter(sent time.Time) bool {
	replies := 0
	for i := 1; i <= len(q.samples); i++ {
		sample := &q.samples[(q.next+len(q.samples)-i)%len(q.samples)]
		if !sample.missedSend.IsZero() {
			continue
		}
		if sample.at.Sub(sent) <= sample.rtt {
			return false
		}
		replies++
		if replies == qualityMinimum {
			return true
		}
	}
	return false
}

func (q *pathQuality) score(now time.Time, interval, timeout time.Duration) (qualityScore, bool) {
	var count, replies, missed int
	var total, queue, variation time.Duration
	var previous, last, lossSample *qualitySample
	// read the ring in insertion order; jitter must not compare arbitrary slots.
	for offset := range q.samples {
		sample := &q.samples[(q.next+offset)%len(q.samples)]
		if sample.at.IsZero() || now.Sub(sample.at) > qualityWindow*interval+timeout {
			continue
		}
		count++
		if !sample.missedSend.IsZero() {
			missed++
			lossSample = sample
			continue
		}
		if last != nil {
			variation += (sample.rtt - last.rtt).Abs()
		}
		previous, last = last, sample
		total += sample.rtt
		queue += sample.queue
		replies++
	}
	if replies < qualityMinimum {
		return qualityScore{}, false
	}
	// probes and overflows sample the same local wait. count it once, and
	// charge unanswered probes separately only when they actually left.
	pressure := q.pressure.cost(now, interval)
	loss := timeout * time.Duration(missed) / time.Duration(count)
	// keep every miss in the full window. one timeout can outlast several
	// good replies; after recovery it cannot also stand in for current delay.
	// repeated loss still weighs on both estimates even between fast replies.
	recentLoss := loss
	if missed == 1 && q.recoveredAfter(lossSample.missedSend) {
		recentLoss = 0
	}
	return qualityScore{
		window: total/time.Duration(replies) + max(queue/time.Duration(replies), pressure) + variation/time.Duration(replies-1) + loss,
		recent: (previous.rtt+last.rtt)/2 + max((previous.queue+last.queue)/2, pressure) + (last.rtt - previous.rtt).Abs() + recentLoss,
	}, true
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

// in the last probe period before a relay times out, send new packets
// through its sibling if two challenges are overdue and the sibling
// just proved a round trip. don't retire either carrier or count a loss
// early: a late authenticated reply can still restore the preference.
func (e *Endpoint) selectableLocked(index int, now time.Time) bool {
	if !e.healthyLocked(index, now) {
		return false
	}
	if index == Direct {
		return true
	}
	p, interval := e.paths[index], e.config.ProbeInterval
	if now.Sub(p.ack) < e.config.PathTimeout-interval {
		return true
	}
	overdue := 0
	grace := max(interval/4, 2*p.stats.RTT)
	for i := range p.quality.probes {
		sent := p.quality.probes[i].sent
		if sent.After(p.ack) && now.Sub(sent) >= grace {
			overdue++
		}
	}
	if overdue < 2 || !e.healthyLocked(1-index, now) {
		return true
	}
	sibling := e.paths[1-index]
	// the sibling's challenge must have left after the gap began.
	return now.Sub(sibling.ack) > interval || sibling.ack.Sub(p.ack) <= interval+sibling.stats.RTT
}

func (e *Endpoint) chooseLocked() { e.chooseAtLocked(time.Now()) }

func (e *Endpoint) chooseAtLocked(now time.Time) {
	// the preference order also gives cold paths a chance to collect evidence.
	preferred := -1
	for _, index := range [...]int{Direct, RelayA, RelayB} {
		if e.selectableLocked(index, now) {
			preferred = index
			break
		}
	}
	if preferred >= 0 {
		if e.config.PathSelection == pathselection.PreferDirect {
			e.selectLocked(preferred, now)
			return
		}
		var current qualityScore
		var mature bool
		if e.selectableLocked(e.active, now) {
			current, mature = e.paths[e.active].quality.score(now, e.config.ProbeInterval, e.config.PathTimeout)
		}
		if !mature {
			// start the two directions apart when both healthy local
			// registrations use the same carrier. the far end of a relay
			// can use a different transport.
			if preferred == RelayA && e.config.Role == 1 && e.selectableLocked(RelayB, now) {
				a, okA := e.paths[RelayA].revision.packetCarrier(RelayA)
				b, okB := e.paths[RelayB].revision.packetCarrier(RelayB)
				if okA && okB && a == b {
					preferred = RelayB
				}
			}
			e.selectLocked(preferred, now)
			return
		}
		best, score := e.active, current
		for _, index := range [...]int{Direct, RelayA, RelayB} {
			if index == e.active || !e.selectableLocked(index, now) {
				continue
			}
			value, ready := e.paths[index].quality.score(now, e.config.ProbeInterval, e.config.PathTimeout)
			if ready && value.window < score.window && value.recent < current.recent {
				best, score = index, value
			}
		}
		// ignore small differences and require several probe periods of better
		// evidence. hold-down applies only to quality changes, never failures.
		margin := max(5*time.Millisecond, current.window/5)
		if best == e.active || current.window-score.window < margin {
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
		if p := e.paths[e.active]; p != nil {
			p.queue.notifySpace()
		}
		e.active, e.selectedAt = index, now
	}
	e.challenger = -1
}
