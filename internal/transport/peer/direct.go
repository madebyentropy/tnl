package peer

import (
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// CurrentBinding returns the revision and whether its packet delivery is active.
// a staged or suspended revision remains the high-water mark, not authority.
func (e *Endpoint) CurrentBinding() (BindingRevision, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.binding, e.bindingActive && e.ctx.Err() == nil
}

// InstallDirect transfers ownership even when the binding or slot rejects it.
// direct delivery belongs only to the exact active binding; replacement fences
// queued input and output without resetting the endpoint's replay history.
// a nil carrier may remove delivery for that same binding after suspension.
// nonnil delivery requires an explicit, nonblocking consent check. wrappers may
// narrow the carrier interface without hiding or bypassing that check.
func (e *Endpoint) InstallDirect(binding BindingRevision, carrier Carrier, consent func() bool) error {
	return e.installDirect(binding, carrier, consent, nil)
}

func (e *Endpoint) installDirect(binding BindingRevision, carrier Carrier, consent func() bool, direct directPacketIO) error {
	e.bindingMu.Lock()
	defer e.bindingMu.Unlock()
	e.mu.Lock()
	if e.ctx.Err() != nil || binding != e.binding || carrier != nil && (!e.bindingActive || consent == nil) || e.config.Direct == nil {
		e.mu.Unlock()
		if carrier != nil {
			_ = carrier.Close()
		}
		return ErrConfiguration
	}
	epoch := e.bindingEpoch
	e.paths[Direct].resetHealthLocked()
	e.chooseLocked()
	e.mu.Unlock()
	// carrier cleanup may join physical calls; it must not hold endpoint state.
	err := e.config.Direct.installCarrier(carrier, consent, direct)
	e.mu.Lock()
	e.paths[Direct].refreshRevisionLocked()
	e.chooseLocked()
	// suspension must not wait for physical cleanup or this serialization lock.
	// if it won during installation, retire the attempt before returning.
	rejected := carrier != nil && (e.ctx.Err() != nil || !e.bindingActive || e.bindingEpoch != epoch)
	if direct != nil && !rejected && err == nil && carrier != nil {
		e.paths[Direct].size = &directPacketSize{needed: true}
		e.paths[Direct].pacer = &directPacer{ready: make(chan struct{}, 1)}
	}
	e.mu.Unlock()
	if rejected {
		_ = e.config.Direct.Install(nil)
		return ErrConfiguration
	}
	return err
}

// after one burst is queued, yield to the sender so quic-go can apply
// backpressure in its own send queue. a stalled sender gets only one wait
// per burst drained, even when further writes fill the rest of the queue.
type directPacer struct {
	ready     chan struct{}
	timer     *time.Timer
	waiting   bool // a producer owns the timer and wakeup
	remaining int  // departures before another producer can wait
}

func (p *directPacer) startLocked() *directPacer {
	if p == nil || p.waiting || p.remaining != 0 {
		return nil
	}
	p.waiting, p.remaining = true, directBurst
	return p
}

func (p *directPacer) resumeLocked() {
	if p == nil || p.remaining == 0 {
		return
	}
	p.remaining = 0
	if p.waiting {
		p.ready <- struct{}{}
	}
}

func (p *directPacer) wait(e *Endpoint, changed <-chan struct{}) {
	if p.timer == nil {
		p.timer = time.NewTimer(time.Millisecond)
	} else {
		p.timer.Reset(time.Millisecond)
	}
	select {
	case <-p.ready:
	case <-changed:
	case <-e.ctx.Done():
	case <-p.timer.C:
	}
	p.timer.Stop()
	e.mu.Lock()
	p.waiting = false
	// a drain can race the deadline or cancellation.
	select {
	case <-p.ready:
	default:
	}
	e.mu.Unlock()
}

func (e *Endpoint) directHealthyLocked(now time.Time) bool {
	p := e.paths[Direct]
	if p == nil || !e.bindingActive || e.ctx.Err() != nil {
		return false
	}
	p.refreshRevisionLocked()
	if p.failed || !p.alive || now.Sub(p.ack) > e.config.PathTimeout {
		return false
	}
	// check presence at selection, not just on the next probe tick. the slot
	// lock also covers removal that raced the revision refresh above.
	slot := e.config.Direct
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.closed || slot.current == nil || p.revision != (carrierRevision{slot: slot, revision: slot.revision}) {
		return false
	}
	return slot.current.consent != nil && slot.current.consent()
}

func (e *Endpoint) directSendAllowedLocked(p *path, frame queuedFrame, whole bool) bool {
	if frame.kind != tunnelv1.PeerData {
		return e.bindingActive
	}
	now := time.Now()
	return e.directHealthyLocked(now) && (!whole || p.size != nil && now.Before(p.size.until))
}
