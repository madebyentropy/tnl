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

func withNetworkPath(ctx context.Context, h tunnelv1.ServiceForwardingHeader) context.Context {
	if h.PublicService == nil {
		return ctx
	}
	source, _ := ctx.Value(publisherTransportKey{}).(publisherPathSource)
	var regions tunnelv1.ServiceNetworkPath
	if h.NetworkPath != nil {
		regions = *h.NetworkPath
	}
	path := observability.NetworkPath{
		Version:   1,
		IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressRegion: regions.IngressRegion,
		RelayServiceID: h.RelayServiceID, RelayID: h.RelayID, RelayRunID: h.RelayRunID, RelayRegion: regions.RelayRegion,
		ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID,
		PublisherConnectionID: h.PublisherConnectionID, ConnectionSlot: h.ConnectionSlot,
		ConnectionAssignmentRevision: h.ConnectionAssignmentRevision, PublisherTransport: string(source.transport),
		VisitorConnectionID: h.VisitorConnectionID, TraceParent: h.TraceContext.TraceParent,
		IngressRelayTransport: regions.IngressRelayTransport,
	}
	return observability.WithNetworkPathSource(ctx, func() observability.NetworkPath {
		snapshot := path
		now := time.Now()
		if age := now.Sub(regions.IngressRelayRTTObservedAt); age >= 0 && age <= muxsession.RTTMaxAge && regions.IngressRelayRTTMillis > 0 {
			snapshot.IngressRelayRTTMillis, snapshot.IngressRelayRTTObservedAt = regions.IngressRelayRTTMillis, regions.IngressRelayRTTObservedAt
		}
		if source.rtt != nil {
			sample := source.rtt()
			snapshot.PublisherRTTMillis, snapshot.PublisherRTTObservedAt = float64(sample.Duration)/float64(time.Millisecond), sample.ObservedAt
		}
		return snapshot
	})
}
