package peer

import (
	"sync"
	"time"
)

// after one burst is queued, yield to the sender so quic-go can apply
// backpressure in its own send queue. a stalled sender gets only one wait
// per burst drained, even when further writes fill the rest of the queue.
type packetPacer struct {
	ready     chan struct{}
	timer     *time.Timer
	waiting   bool // a producer owns the timer and wakeup
	remaining int  // departures before another producer can wait
}

func newPacketPacer() *packetPacer {
	return &packetPacer{ready: make(chan struct{}, 1)}
}

func (p *packetPacer) startLocked() *packetPacer {
	if p == nil || p.waiting || p.remaining != 0 {
		return nil
	}
	p.waiting, p.remaining = true, directBurst
	return p
}

func (p *packetPacer) dequeueLocked(depth int) {
	if p == nil || p.remaining == 0 {
		return
	}
	if p.remaining == 1 || depth == 0 {
		p.resumeLocked()
	} else {
		p.remaining--
	}
}

func (p *packetPacer) resumeLocked() {
	if p == nil || p.remaining == 0 {
		return
	}
	p.remaining = 0
	if p.waiting {
		p.ready <- struct{}{}
	}
}

func (p *packetPacer) wait(mu *sync.Mutex, done, changed <-chan struct{}, limit time.Duration) {
	if p.timer == nil {
		p.timer = time.NewTimer(limit)
	} else {
		p.timer.Reset(limit)
	}
	select {
	case <-p.ready:
	case <-changed:
	case <-done:
	case <-p.timer.C:
	}
	p.timer.Stop()
	mu.Lock()
	p.waiting = false
	// a drain can race the deadline or cancellation.
	select {
	case <-p.ready:
	default:
	}
	mu.Unlock()
}
