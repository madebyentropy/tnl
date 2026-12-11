package ingress

import (
	"io"
	"math"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// ingressPeerObservations borrows installed outer sessions. it never opens a
// connection, changes a selection, or extends carrier authority.
type ingressPeerObservations struct {
	mu       sync.Mutex
	number   uint64
	carriers [2]ingressPathCarrier
}

type ingressPathCarrier struct {
	header      tunnelv1.ServiceForwardingHeader
	observation peer.DeliveryObservation
	current     func() bool
	sample      func() tunnelv1.NetworkPathHop
}

// install follows physical installation under the existing carrier gate. outer
// retains the exact session that accepted this header, including pool retries.
func (p *ingressPeerObservations) install(h tunnelv1.ServiceForwardingHeader, slot *peer.CarrierSlot, outer *serviceForwardingConn) {
	if outer == nil || outer.session == nil || slot == nil || h.Peer == nil || h.ConnectionSlot > 1 ||
		outer.header.Peer == nil || outer.header.Peer.PeerID != h.Peer.PeerID || outer.header.Peer.Revision != h.Peer.Revision ||
		tunnel.ServiceForwardingRef(outer.header) != tunnel.ServiceForwardingRef(h) {
		return
	}
	token := slot.Generation()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.carriers[h.ConnectionSlot] = ingressPathCarrier{header: outer.header, observation: peer.DeliveryObservation{Carrier: token},
		current: func() bool { return slot.Current(token) && outer.session.Err() == nil },
		sample: func() tunnelv1.NetworkPathHop {
			sample := outer.session.RTT()
			return tunnelv1.NetworkPathHop{Transport: string(outer.transport),
				RTTMillis: float64(sample.Duration) / float64(time.Millisecond), ObservedAt: sample.ObservedAt}
		}}
}

// header adds diagnostics only to an existing inner renewal. callers sample the
// endpoint before entering this helper and supply current validated routing state.
// unknown selection remains unknown; first-hop samples keep their own timestamps.
func (p *ingressPeerObservations) header(h tunnelv1.ServiceForwardingHeader, state ServicePeerState, selected peer.DeliveryObservation, available bool) tunnelv1.ServiceForwardingHeader {
	path := tunnelv1.ServiceNetworkPath{Version: 1}
	if h.NetworkPath != nil {
		path = *h.NetworkPath
	}
	path.Observation = nil
	h.NetworkPath = &path
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if h.Peer == nil || h.ServiceID != state.ServiceID || h.ServiceRunID != state.RunID || h.RunNumber != state.RunNumber ||
		h.PublicService == nil || *h.PublicService != state.Ingress || !state.Until.After(now) || p.number == math.MaxUint64 {
		return h
	}
	p.number++
	o := tunnelv1.NetworkPathObservation{Version: 1, Number: p.number, AccessPath: "public",
		ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, PeerID: h.Peer.PeerID, BindingGeneration: 1, ObservedAt: now}
	binding := peer.BindingRevision{PairID: o.PeerID, Generation: 1}
	available = available && selected.Binding == binding && tunnelv1.NetworkPathTimeFresh(selected.ObservedAt, now)
	for _, relay := range state.Relays {
		slot := relay.ConnectionSlot
		if slot < 0 || slot > 1 || !relay.ServingUntil.After(now) {
			continue
		}
		c := p.carriers[slot]
		ref := privateRelayRef(h, relay)
		if c.current == nil || !c.current() || c.header.Peer.PeerID != o.PeerID ||
			tunnel.ServiceForwardingRef(c.header) != ref || c.header.RelayID != relay.RelayId ||
			c.header.RelayRunID != relay.RelayRunId || c.header.RelayLeaseRevision != uint64(relay.RelayLeaseRevision) {
			continue
		}
		hop := c.sample().Fresh(time.Now())
		if !c.current() {
			continue
		}
		o.Relays = append(o.Relays, tunnelv1.NetworkPathRelay{Connection: ref, RelayID: relay.RelayId, RelayRunID: relay.RelayRunId,
			RelayLeaseRevision: uint64(relay.RelayLeaseRevision), CarrierRevision: c.header.Peer.Revision, Hop: hop})
		if available && selected.Path == slot && selected.Carrier == c.observation.Carrier {
			value := uint8(slot)
			o.Delivery, o.ConnectionSlot, o.ObservedAt = "relay", &value, selected.ObservedAt
		}
	}
	if available && selected.Path == peer.Direct {
		o.Delivery, o.ObservedAt = "direct", selected.ObservedAt
	}
	if o.Validate() == nil {
		path.Observation = &o
		if err := tunnelv1.WriteServiceForwardingHeader(io.Discard, h); err != nil {
			// optional diagnostics cannot make a valid renewal exceed its
			// existing frame bound.
			path.Observation = nil
		}
	}
	return h
}
