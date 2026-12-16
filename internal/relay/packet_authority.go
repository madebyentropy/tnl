package relay

import (
	"context"
	"sync/atomic"
	"time"

	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// the registry replaces this identity even when a publisher connection ID
// is used again. removal invalidates it before closing the borrowed session.
type publisherInstallation struct {
	registry *ServiceRegistry
}

func leasePermits(lease *relayv1.RelayLease, now time.Time, establishedIngress bool) bool {
	return lease.ServingUntil.After(now) && (!lease.Draining ||
		establishedIngress && lease.DrainDeadline != nil && lease.DrainDeadline.After(now))
}

// only a validated candidate can supply the immutable assignment and lease
// identity. a renewal can change deadlines, never the circuit's destination.
type packetAuthority struct {
	snapshot   func() *LeaseSnapshot
	lease      *leaseIdentity
	connection *serviceConnection
	installed  *publisherInstallation
}

func (c *serviceConnection) packetAuthority(snapshot func() *LeaseSnapshot, opening *LeaseSnapshot) packetAuthority {
	if opening == nil || opening.continuity == nil || *opening.continuity != leaseID(&c.lease) {
		return packetAuthority{}
	}
	return packetAuthority{snapshot, opening.continuity, c, c.installed.Load()}
}

func (a *packetAuthority) live() *LeaseSnapshot {
	if a.installed == nil {
		return nil
	}
	lease := a.snapshot()
	if lease == nil || lease.continuity != a.lease {
		return nil
	}
	return lease
}

func (a *packetAuthority) current(lease *LeaseSnapshot) bool {
	return a.installed != nil && a.connection.installed.Load() == a.installed &&
		!a.installed.registry.closed.Load() && a.snapshot() == lease
}

// a connector has no drain grace. its current claim must still point at
// this installation and this process's signing key. the bridge lock covers
// the selected delivery, active state and renewal deadline.
type connectorPacketGrant struct {
	authority packetAuthority
	signer    *string
}

func (g *connectorPacketGrant) live(until time.Time) bool {
	// a serving renewal can land during the clock read. resample under
	// the new deadline without treating the renewal as a lost carrier.
	for range 2 {
		snapshot := g.authority.live()
		if snapshot == nil || g.signer == nil || snapshot.lease.PeerSigningPublicKey != g.signer {
			return false
		}
		now := time.Now()
		allowed := until.After(now) && leasePermits(&snapshot.lease, now, false) &&
			!g.authority.installed.registry.draining.Load() && !g.authority.connection.paths.draining.Load()
		if g.authority.current(snapshot) {
			return allowed
		}
	}
	return false
}

// an ingress grant ends at the earlier of its routing and serving limits.
// the registry's drain rejects reservations, not established visitors.
type ingressPacketGrant struct {
	authority packetAuthority
	life      context.Context
	until     atomic.Pointer[time.Time]
	now       func() time.Time
}

func (g *ingressPacketGrant) publish(h tunnelv1.ServiceForwardingHeader) {
	until := h.ExpiresAt
	if h.ServingUntil.Before(until) {
		until = h.ServingUntil
	}
	g.until.Store(&until)
}

func (rc *servicePeerCarrier) permitsOpening() bool {
	return rc.permits(false) && !rc.grant.authority.installed.registry.draining.Load()
}

func (rc *servicePeerCarrier) permitsPackets() bool {
	return rc.permits(true)
}

func (rc *servicePeerCarrier) permits(established bool) bool {
	g := &rc.grant
	// the clock can race renewal or retirement. if an identity changed,
	// repeat the decision under the grant writer's lock. never reuse a
	// decision across a socket wait or a partial write.
	if allowed, stable := g.check(established); stable {
		return allowed
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	allowed, stable := g.check(established)
	return allowed && stable
}

func (g *ingressPacketGrant) check(established bool) (allowed, stable bool) {
	until, snapshot := g.until.Load(), g.authority.live()
	if until == nil || snapshot == nil {
		return false, true
	}
	now := g.now()
	allowed = until.After(now) && leasePermits(&snapshot.lease, now, established) && g.life.Err() == nil
	return allowed, g.until.Load() == until && g.authority.current(snapshot)
}
