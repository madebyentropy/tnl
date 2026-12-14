package service

import (
	"context"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type publisherTransportKey struct{}
type publisherPathSource struct {
	transport tunnel.Transport
	rtt       func() muxsession.RTTSample
}

func (c *Claimed) pathSource() publisherPathSource {
	if c == nil {
		return publisherPathSource{}
	}
	source := publisherPathSource{transport: c.transport}
	if c.session != nil {
		source.rtt = c.session.RTT
	}
	return source
}

type peerPathSourceKey struct{}

// withPeerPathSource retains an owner sampler until HTTP freezes one request.
func withPeerPathSource(ctx context.Context, source func() observability.NetworkPath) context.Context {
	return context.WithValue(ctx, peerPathSourceKey{}, source)
}

func withNetworkPath(ctx context.Context, h tunnelv1.ServiceForwardingHeader) context.Context {
	if source, ok := ctx.Value(peerPathSourceKey{}).(func() observability.NetworkPath); ok {
		return observability.WithNetworkPathSource(ctx, source)
	}
	if h.PublicService == nil {
		return ctx
	}
	source, _ := ctx.Value(publisherTransportKey{}).(publisherPathSource)
	var regions tunnelv1.ServiceNetworkPath
	if h.NetworkPath != nil {
		regions = *h.NetworkPath
	}
	path := observability.NetworkPath{
		Version: 2, AccessPath: "public",
		IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressRegion: regions.IngressRegion,
		ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID,
		VisitorConnectionID: h.VisitorConnectionID, TraceParent: h.TraceContext.TraceParent,
	}
	return observability.WithNetworkPathSource(ctx, func() observability.NetworkPath {
		snapshot := path
		// a peer header names bootstrap provenance, not current selection.
		if h.Peer == nil && ctx.Err() == nil {
			relay := tunnelv1.NetworkPathRelay{
				Connection: tunnel.ServiceForwardingRef(h), RelayID: h.RelayID, RelayRunID: h.RelayRunID,
				RelayLeaseRevision: h.RelayLeaseRevision, Region: regions.RelayRegion,
				Hop: tunnelv1.NetworkPathHop{Transport: regions.IngressRelayTransport, RTTMillis: regions.IngressRelayRTTMillis, ObservedAt: regions.IngressRelayRTTObservedAt},
			}
			hop := samplePathHop(source)
			if ctx.Err() != nil {
				return snapshot
			}
			now := time.Now()
			direction := observability.ProjectNetworkDirection("public", observability.NetworkDirectionSample{
				Delivery: "relay", ObservedAt: now, Relay: relay, PublisherHop: hop,
			}, now)
			snapshot.ToPublisher, snapshot.FromPublisher = direction, direction
		}
		return snapshot
	})
}

func samplePathHop(source publisherPathSource) tunnelv1.NetworkPathHop {
	hop := tunnelv1.NetworkPathHop{Transport: string(source.transport)}
	if source.rtt != nil {
		sample := source.rtt()
		hop.RTTMillis, hop.ObservedAt = float64(sample.Duration)/float64(time.Millisecond), sample.ObservedAt
	}
	return hop
}

type peerPathCarrier struct {
	relay       tunnelv1.NetworkPathRelay
	observation peer.DeliveryObservation
	current     func() bool
	source      publisherPathSource
}

// use only the remote hop. the owner supplies the relay identity and any
// authenticated region, and checks the exact carrier on both sides of the read.
func (c *peerPathCarrier) sample(at time.Time, first *tunnelv1.NetworkPathHop) observability.NetworkDirectionSample {
	if c.current == nil || !c.current() {
		return observability.NetworkDirectionSample{}
	}
	relay := c.relay
	if first != nil {
		relay.Hop = *first
	}
	hop := samplePathHop(c.source)
	if !c.current() {
		return observability.NetworkDirectionSample{}
	}
	return observability.NetworkDirectionSample{Delivery: "relay", ObservedAt: at, Relay: relay, PublisherHop: hop}
}

type peerPathCarriers [2]peerPathCarrier

// the owner holds its state lock and supplies only a current remote binding.
// either direction may be unknown, direct, or on a different relay.
func (carriers *peerPathCarriers) sample(remote tunnelv1.NetworkPathObservation, matches func(tunnelv1.NetworkPathRelay) bool,
	selected peer.DeliveryObservation, available bool, binding peer.BindingRevision, rtt func() muxsession.RTTSample,
) observability.NetworkPathSample {
	sample := observability.NetworkPathSample{PublisherRTT: samplePathHop(publisherPathSource{rtt: rtt})}
	var first [2]*tunnelv1.NetworkPathHop
	if o, fresh := remote.Fresh(time.Now()); fresh {
		for i := range o.Relays {
			r := &o.Relays[i]
			if matches(*r) {
				first[r.Connection.ConnectionSlot] = &r.Hop
			}
		}
		if o.Delivery == "direct" {
			sample.ToPublisher = observability.NetworkDirectionSample{Delivery: "direct", ObservedAt: o.ObservedAt}
		} else if slot := o.ConnectionSlot; slot != nil && first[*slot] != nil {
			sample.ToPublisher = carriers[*slot].sample(o.ObservedAt, first[*slot])
		}
	}
	if !available || selected.Binding != binding || !tunnelv1.NetworkPathTimeFresh(selected.ObservedAt, time.Now()) {
		return sample
	}
	if slot := selected.Path; slot == peer.Direct {
		sample.FromPublisher = observability.NetworkDirectionSample{Delivery: "direct", ObservedAt: selected.ObservedAt}
	} else if slot >= 0 && slot < len(carriers) && selected.Carrier == carriers[slot].observation.Carrier {
		sample.FromPublisher = carriers[slot].sample(selected.ObservedAt, first[slot])
	}
	return sample
}

type remotePathObservation struct {
	number uint64
	value  tunnelv1.NetworkPathObservation
}

// store runs under the role owner's state lock, after exact identity checks.
func (r *remotePathObservation) store(o tunnelv1.NetworkPathObservation, now time.Time) {
	if o.Number <= r.number {
		return
	}
	if fresh, ok := o.Fresh(now); ok {
		r.number, r.value = o.Number, fresh
	}
}
