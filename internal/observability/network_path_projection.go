package observability

import (
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// NetworkDirectionSample contains detached observations of one selected path.
// callers authenticate the selection and relay, sample their sessions, and
// recheck the exact carrier before passing these values to the projector.
type NetworkDirectionSample struct {
	Delivery     string
	ObservedAt   time.Time
	Relay        tunnelv1.NetworkPathRelay
	PublisherHop tunnelv1.NetworkPathHop
}

// NetworkPathSample keeps the peer RTT and each direction independent.
type NetworkPathSample struct {
	PublisherRTT  tunnelv1.NetworkPathHop
	ToPublisher   NetworkDirectionSample
	FromPublisher NetworkDirectionSample
}

// ProjectNetworkPath replaces observations on a detached correlation snapshot.
// it owns no session, callback, authentication, or lifetime checks.
func ProjectNetworkPath(base NetworkPath, sample NetworkPathSample, now time.Time) NetworkPath {
	hop := sample.PublisherRTT.Fresh(now)
	base.PublisherRTTMillis, base.PublisherRTTObservedAt = hop.RTTMillis, hop.ObservedAt
	base.ToPublisher = ProjectNetworkDirection(base.AccessPath, sample.ToPublisher, now)
	base.FromPublisher = ProjectNetworkDirection(base.AccessPath, sample.FromPublisher, now)
	return base
}

// ProjectNetworkDirection projects authenticated wire observations. wire hop
// limits apply here; tolerant HTTP/JSON diagnostics and saved history have
// separate contracts and must not use this as their decoder.
func ProjectNetworkDirection(access string, sample NetworkDirectionSample, now time.Time) NetworkDirection {
	if access != "public" && access != "connector" || !tunnelv1.NetworkPathTimeFresh(sample.ObservedAt, now) {
		return NetworkDirection{}
	}
	if sample.Delivery == "direct" {
		return NetworkDirection{Delivery: "direct", ObservedAt: sample.ObservedAt}
	}
	if sample.Delivery != "relay" || sample.Relay.Connection.ConnectionSlot > 1 {
		return NetworkDirection{}
	}
	relay, c := sample.Relay, sample.Relay.Connection
	first, last := relay.Hop.Fresh(now), sample.PublisherHop.Fresh(now)
	d := NetworkDirection{
		Delivery: "relay", ObservedAt: sample.ObservedAt, RelayServiceID: c.RelayServiceID,
		RelayID: relay.RelayID, RelayRunID: relay.RelayRunID, RelayRegion: relay.Region,
		PublisherConnectionID: c.PublisherConnectionID, ConnectionSlot: c.ConnectionSlot,
		ConnectionAssignmentRevision: c.ConnectionAssignmentRevision,
		RelayPublisherTransport:      last.Transport, RelayPublisherRTTMillis: last.RTTMillis,
		RelayPublisherRTTObservedAt: last.ObservedAt,
	}
	if access == "public" {
		d.IngressRelayTransport, d.IngressRelayRTTMillis, d.IngressRelayRTTObservedAt = first.Transport, first.RTTMillis, first.ObservedAt
	} else {
		d.ConnectorRelayTransport, d.ConnectorRelayRTTMillis, d.ConnectorRelayRTTObservedAt = first.Transport, first.RTTMillis, first.ObservedAt
	}
	return d
}
