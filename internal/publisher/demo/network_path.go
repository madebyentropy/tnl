package demo

import (
	"math"
	"net/http"
	"strconv"

	"github.com/madebyentropy/tnl/internal/observability"
)

// the publisher replaces these individual headers before application dispatch.
// the demo consumes them like any other HTTP application, including on loopback.
func requestNetworkPath(h http.Header) *observability.NetworkPath {
	if h.Get("Tnl-Visitor-Connection-Id") == "" {
		return nil
	}
	p := &observability.NetworkPath{Version: 1,
		IngressID: h.Get("Tnl-Ingress-Id"), IngressRunID: h.Get("Tnl-Ingress-Run-Id"), IngressRegion: h.Get("Tnl-Ingress-Region"),
		RelayID: h.Get("Tnl-Relay-Id"), RelayRunID: h.Get("Tnl-Relay-Run-Id"), RelayServiceID: h.Get("Tnl-Relay-Service-Id"), RelayRegion: h.Get("Tnl-Relay-Region"),
		ServiceID: h.Get("Tnl-Service-Id"), ServiceRunID: h.Get("Tnl-Service-Run-Id"),
		PublisherConnectionID: h.Get("Tnl-Publisher-Connection-Id"), VisitorConnectionID: h.Get("Tnl-Visitor-Connection-Id"),
		IngressRelayTransport: h.Get("Tnl-Ingress-Relay-Transport"), PublisherTransport: h.Get("Tnl-Publisher-Transport"), TraceParent: h.Get("Tnl-Traceparent"),
	}
	slot, _ := strconv.ParseUint(h.Get("Tnl-Publisher-Connection-Slot"), 10, 8)
	p.ConnectionSlot = uint8(slot)
	p.ConnectionAssignmentRevision, _ = strconv.ParseUint(h.Get("Tnl-Publisher-Connection-Assignment-Revision"), 10, 64)
	for name, target := range map[string]*float64{"Tnl-Ingress-Relay-Rtt-Ms": &p.IngressRelayRTTMillis, "Tnl-Publisher-Rtt-Ms": &p.PublisherRTTMillis} {
		if value, err := strconv.ParseFloat(h.Get(name), 64); err == nil && value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0) {
			*target = value
		}
	}
	return p
}
