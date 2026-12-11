package httpstream

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

type pathTextField[T any] struct {
	name  string
	value func(*T) *string
}

var pathCorrelationFields = []pathTextField[observability.NetworkPath]{
	{"Tnl-Service-Id", func(p *observability.NetworkPath) *string { return &p.ServiceID }},
	{"Tnl-Service-Run-Id", func(p *observability.NetworkPath) *string { return &p.ServiceRunID }},
	{"Tnl-Visitor-Connection-Id", func(p *observability.NetworkPath) *string { return &p.VisitorConnectionID }},
	{"Tnl-Traceparent", func(p *observability.NetworkPath) *string { return &p.TraceParent }},
}

var pathIngressFields = []pathTextField[observability.NetworkPath]{
	{"Tnl-Ingress-Id", func(p *observability.NetworkPath) *string { return &p.IngressID }},
	{"Tnl-Ingress-Run-Id", func(p *observability.NetworkPath) *string { return &p.IngressRunID }},
	{"Tnl-Ingress-Region", func(p *observability.NetworkPath) *string { return &p.IngressRegion }},
}

var pathRelayFields = []pathTextField[observability.NetworkDirection]{
	{"Relay-Service-Id", func(d *observability.NetworkDirection) *string { return &d.RelayServiceID }},
	{"Relay-Id", func(d *observability.NetworkDirection) *string { return &d.RelayID }},
	{"Relay-Run-Id", func(d *observability.NetworkDirection) *string { return &d.RelayRunID }},
	{"Relay-Region", func(d *observability.NetworkDirection) *string { return &d.RelayRegion }},
	{"Publisher-Connection-Id", func(d *observability.NetworkDirection) *string { return &d.PublisherConnectionID }},
}

type pathHopFields struct {
	transport  *string
	millis     *float64
	observedAt *time.Time
}

var pathHops = []struct {
	name, access string
	fields       func(*observability.NetworkDirection) pathHopFields
}{
	{"Ingress-Relay", "public", func(d *observability.NetworkDirection) pathHopFields {
		return pathHopFields{&d.IngressRelayTransport, &d.IngressRelayRTTMillis, &d.IngressRelayRTTObservedAt}
	}},
	{"Connector-Relay", "connector", func(d *observability.NetworkDirection) pathHopFields {
		return pathHopFields{&d.ConnectorRelayTransport, &d.ConnectorRelayRTTMillis, &d.ConnectorRelayRTTObservedAt}
	}},
	{"Relay-Publisher", "", func(d *observability.NetworkDirection) pathHopFields {
		return pathHopFields{&d.RelayPublisherTransport, &d.RelayPublisherRTTMillis, &d.RelayPublisherRTTObservedAt}
	}},
}

var pathDirections = []struct {
	prefix string
	value  func(*observability.NetworkPath) *observability.NetworkDirection
}{
	{"Tnl-To-Publisher-", func(p *observability.NetworkPath) *observability.NetworkDirection { return &p.ToPublisher }},
	{"Tnl-From-Publisher-", func(p *observability.NetworkPath) *observability.NetworkDirection { return &p.FromPublisher }},
}

const (
	pathDeliveryField    = "Delivery"
	pathObservedField    = "Delivery-Observed-At"
	pathSlotField        = "Publisher-Connection-Slot"
	pathRevisionField    = "Publisher-Connection-Assignment-Revision"
	pathTransportField   = "-Transport"
	pathRTTField         = "-Rtt-Ms"
	pathRTTObservedField = "-Rtt-Observed-At"
)

// activePathHeaderNames derives spoof protection from the codec's field owners.
// retired names are reserved separately and are never decoded or emitted.
func activePathHeaderNames() []string {
	names := []string{"Tnl-Access-Path", "Tnl-Publisher" + pathRTTField, "Tnl-Publisher" + pathRTTObservedField}
	for _, fields := range [][]pathTextField[observability.NetworkPath]{pathCorrelationFields, pathIngressFields} {
		for _, field := range fields {
			names = append(names, field.name)
		}
	}
	for _, direction := range pathDirections {
		for _, field := range []string{pathDeliveryField, pathObservedField, pathSlotField, pathRevisionField} {
			names = append(names, direction.prefix+field)
		}
		for _, field := range pathRelayFields {
			names = append(names, direction.prefix+field.name)
		}
		for _, hop := range pathHops {
			for _, field := range []string{pathTransportField, pathRTTField, pathRTTObservedField} {
				names = append(names, direction.prefix+hop.name+field)
			}
		}
	}
	return names
}

func safePathHeader(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// EncodeNetworkPathHeaders encodes a live diagnostic snapshot using one clock.
// request freezing and response authorization remain with the HTTP middleware.
func EncodeNetworkPathHeaders(p observability.NetworkPath, now time.Time) http.Header {
	headers := make(http.Header)
	for name, value := range pathHeadersAt(p, now) {
		if safePathHeader(value) {
			headers.Set(name, value)
		}
	}
	return headers
}

func pathHeadersAt(p observability.NetworkPath, now time.Time) map[string]string {
	headers := make(map[string]string)
	for _, field := range pathCorrelationFields {
		headers[field.name] = *field.value(&p)
	}
	switch p.AccessPath {
	case "public":
		for _, field := range pathIngressFields {
			headers[field.name] = *field.value(&p)
		}
	case "connector":
	default:
		return headers
	}
	headers["Tnl-Access-Path"] = p.AccessPath
	addPathRTT(headers, "Tnl-Publisher", p.PublisherRTTMillis, p.PublisherRTTObservedAt, now)
	for _, direction := range pathDirections {
		addDirectionHeaders(headers, direction.prefix, p.AccessPath, *direction.value(&p), now)
	}
	return headers
}

func addDirectionHeaders(headers map[string]string, prefix, access string, d observability.NetworkDirection, now time.Time) {
	if (d.Delivery != "direct" && d.Delivery != "relay") || !freshPathObservation(d.ObservedAt, now) {
		return
	}
	headers[prefix+pathDeliveryField] = d.Delivery
	headers[prefix+pathObservedField] = d.ObservedAt.UTC().Format(time.RFC3339Nano)
	if d.Delivery != "relay" {
		return
	}
	for _, field := range pathRelayFields {
		headers[prefix+field.name] = *field.value(&d)
	}
	if safePathHeader(d.PublisherConnectionID) && d.ConnectionSlot <= 1 && d.ConnectionAssignmentRevision != 0 {
		headers[prefix+pathSlotField] = strconv.FormatUint(uint64(d.ConnectionSlot), 10)
		headers[prefix+pathRevisionField] = strconv.FormatUint(d.ConnectionAssignmentRevision, 10)
	}
	for _, hop := range pathHops {
		if hop.access != "" && hop.access != access {
			continue
		}
		fields := hop.fields(&d)
		if validPathTransport(*fields.transport) {
			headers[prefix+hop.name+pathTransportField] = *fields.transport
		}
		addPathRTT(headers, prefix+hop.name, *fields.millis, *fields.observedAt, now)
	}
}

func addPathRTT(headers map[string]string, prefix string, millis float64, observedAt, now time.Time) {
	if validPathRTT(millis) && freshPathObservation(observedAt, now) {
		headers[prefix+pathRTTField] = strconv.FormatFloat(millis, 'f', 3, 64)
		headers[prefix+pathRTTObservedField] = observedAt.UTC().Format(time.RFC3339Nano)
	}
}

// DecodeNetworkPathHeaders consumes ordinary HTTP headers, including on loopback.
// invalid optional fields do not erase independent observations. diagnostic RTTs
// need only be finite and positive; the authenticated wire's 60s cap is separate.
func DecodeNetworkPathHeaders(headers http.Header, now time.Time) *observability.NetworkPath {
	text := func(name string) string {
		value := headers.Get(name)
		if safePathHeader(value) {
			return value
		}
		return ""
	}
	p := &observability.NetworkPath{Version: 2}
	for _, field := range pathCorrelationFields {
		*field.value(p) = text(field.name)
	}
	if p.VisitorConnectionID == "" {
		return nil
	}
	p.AccessPath = text("Tnl-Access-Path")
	switch p.AccessPath {
	case "public":
		for _, field := range pathIngressFields {
			*field.value(p) = text(field.name)
		}
	case "connector":
	default:
		p.AccessPath = ""
		return p
	}
	p.PublisherRTTMillis, p.PublisherRTTObservedAt = readPathRTT(headers, "Tnl-Publisher", now)
	for _, direction := range pathDirections {
		prefix, d := direction.prefix, direction.value(p)
		delivery := text(prefix + pathDeliveryField)
		at := readPathTime(headers.Get(prefix+pathObservedField), now)
		if (delivery != "direct" && delivery != "relay") || at.IsZero() {
			continue
		}
		d.Delivery, d.ObservedAt = delivery, at
		if delivery == "direct" {
			continue
		}
		for _, field := range pathRelayFields {
			*field.value(d) = text(prefix + field.name)
		}
		slot := headers.Get(prefix + pathSlotField)
		revision, err := strconv.ParseUint(headers.Get(prefix+pathRevisionField), 10, 64)
		if (slot == "0" || slot == "1") && err == nil && revision != 0 && d.PublisherConnectionID != "" {
			d.ConnectionSlot, d.ConnectionAssignmentRevision = uint8(slot[0]-'0'), revision
		}
		for _, hop := range pathHops {
			if hop.access != "" && hop.access != p.AccessPath {
				continue
			}
			fields := hop.fields(d)
			if transport := text(prefix + hop.name + pathTransportField); validPathTransport(transport) {
				*fields.transport = transport
			}
			*fields.millis, *fields.observedAt = readPathRTT(headers, prefix+hop.name, now)
		}
	}
	return p
}

func readPathRTT(headers http.Header, prefix string, now time.Time) (float64, time.Time) {
	at := readPathTime(headers.Get(prefix+pathRTTObservedField), now)
	value, err := strconv.ParseFloat(headers.Get(prefix+pathRTTField), 64)
	if at.IsZero() || err != nil || !validPathRTT(value) {
		return 0, time.Time{}
	}
	return value, at
}

func readPathTime(value string, now time.Time) time.Time {
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || !freshPathObservation(at, now) {
		return time.Time{}
	}
	return at
}

func freshPathObservation(observedAt, now time.Time) bool {
	return !observedAt.IsZero() && !observedAt.After(now) && now.Sub(observedAt) <= observability.RTTMaxAge
}

func validPathRTT(value float64) bool {
	return value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0)
}

func validPathTransport(value string) bool { return value == "quic" || value == "wss" }
