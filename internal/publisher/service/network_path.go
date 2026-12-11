package service

import (
	"context"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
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
