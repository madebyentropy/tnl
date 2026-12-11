package demo

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

// the publisher replaces these individual headers before application dispatch.
// the demo consumes them like any other HTTP application, including on loopback.
func requestNetworkPath(h http.Header) *observability.NetworkPath {
	if h.Get("Tnl-Visitor-Connection-Id") == "" {
		return nil
	}
	p := &observability.NetworkPath{Version: 2,
		IngressID: h.Get("Tnl-Ingress-Id"), IngressRunID: h.Get("Tnl-Ingress-Run-Id"), IngressRegion: h.Get("Tnl-Ingress-Region"),
		ServiceID: h.Get("Tnl-Service-Id"), ServiceRunID: h.Get("Tnl-Service-Run-Id"),
		VisitorConnectionID: h.Get("Tnl-Visitor-Connection-Id"), TraceParent: h.Get("Tnl-Traceparent"),
	}
	if access := h.Get("Tnl-Access-Path"); access == "public" || access == "connector" {
		p.AccessPath = access
	}
	now := time.Now()
	observed := func(name string) time.Time {
		at, err := time.Parse(time.RFC3339Nano, h.Get(name))
		if err != nil || at.After(now) || now.Sub(at) > observability.RTTMaxAge {
			return time.Time{}
		}
		return at
	}
	rtt := func(prefix string) (float64, time.Time) {
		at := observed(prefix + "-Rtt-Observed-At")
		value, err := strconv.ParseFloat(h.Get(prefix+"-Rtt-Ms"), 64)
		if at.IsZero() || err != nil || value <= 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return 0, time.Time{}
		}
		return value, at
	}
	if p.AccessPath == "" {
		return p
	}
	p.PublisherRTTMillis, p.PublisherRTTObservedAt = rtt("Tnl-Publisher")
	for prefix, direction := range map[string]*observability.NetworkDirection{
		"Tnl-To-Publisher-": &p.ToPublisher, "Tnl-From-Publisher-": &p.FromPublisher,
	} {
		delivery, at := h.Get(prefix+"Delivery"), observed(prefix+"Delivery-Observed-At")
		if (delivery != "direct" && delivery != "relay") || at.IsZero() {
			continue
		}
		direction.Delivery, direction.ObservedAt = delivery, at
		if delivery == "direct" {
			continue
		}
		direction.RelayServiceID, direction.RelayID = h.Get(prefix+"Relay-Service-Id"), h.Get(prefix+"Relay-Id")
		direction.RelayRunID, direction.RelayRegion = h.Get(prefix+"Relay-Run-Id"), h.Get(prefix+"Relay-Region")
		direction.PublisherConnectionID = h.Get(prefix + "Publisher-Connection-Id")
		slot, slotErr := strconv.ParseUint(h.Get(prefix+"Publisher-Connection-Slot"), 10, 8)
		revision, revisionErr := strconv.ParseUint(h.Get(prefix+"Publisher-Connection-Assignment-Revision"), 10, 64)
		if slotErr == nil && slot <= 1 && revisionErr == nil && direction.PublisherConnectionID != "" {
			direction.ConnectionSlot, direction.ConnectionAssignmentRevision = uint8(slot), revision
		}
		if p.AccessPath == "public" {
			direction.IngressRelayTransport = h.Get(prefix + "Ingress-Relay-Transport")
			direction.IngressRelayRTTMillis, direction.IngressRelayRTTObservedAt = rtt(prefix + "Ingress-Relay")
		} else {
			direction.ConnectorRelayTransport = h.Get(prefix + "Connector-Relay-Transport")
			direction.ConnectorRelayRTTMillis, direction.ConnectorRelayRTTObservedAt = rtt(prefix + "Connector-Relay")
		}
		direction.RelayPublisherTransport = h.Get(prefix + "Relay-Publisher-Transport")
		direction.RelayPublisherRTTMillis, direction.RelayPublisherRTTObservedAt = rtt(prefix + "Relay-Publisher")
	}
	return p
}
