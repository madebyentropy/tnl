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
		e.paths[Direct].size = &packetSize{needed: true}
		e.paths[Direct].pacer = newPacketPacer()
	}
	e.mu.Unlock()
	if rejected {
		_ = e.config.Direct.Install(nil)
		return ErrConfiguration
	}
	return err
}

func (e *Endpoint) directHealthyLocked(now time.Time) bool {
	p := e.paths[Direct]
	if p == nil || !e.bindingActive || e.ctx.Err() != nil {
		return false
	}
	p.refreshRevisionLocked()
	// check presence at selection, not just on the next probe tick. the slot
	// lock also covers removal that raced the revision refresh above.
	slot := e.config.Direct
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return p.revision.slot == slot && p.revision.availableLocked() && e.directLiveLocked(now, p.revision)
}

// the endpoint and this exact installed revision are locked together.
// consent and probe freshness can still expire between packets.
func (e *Endpoint) directLiveLocked(now time.Time, revision carrierRevision) bool {
	p := e.paths[Direct]
	if p == nil || revision.slot == nil || revision.slot != e.config.Direct || p.revision != revision ||
		p.failed || !p.alive || now.Sub(p.ack) > e.config.PathTimeout {
		return false
	}
	c := revision.slot.current
	return c.consent != nil && c.consent()
}

func (e *Endpoint) directSendAllowedLocked(p *path, kind tunnelv1.PeerPacketKind, whole bool) bool {
	if kind != tunnelv1.PeerData {
		return e.bindingActive
	}
	now := time.Now()
	return e.directHealthyLocked(now) && (!whole || p.size != nil && now.Before(p.size.until))
}

// admission to the socket queue does not extend a nomination or size proof.
func (e *Endpoint) directWriteCurrent(revision carrierRevision, epoch uint64, kind tunnelv1.PeerPacketKind, whole bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.paths[Direct]
	return e.ctx.Err() == nil && epoch == e.bindingEpoch && revision.available() &&
		e.directSendAllowedLocked(p, kind, whole) && revision == p.revision
}
