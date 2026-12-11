package observability

import (
	"context"
	"encoding/json"
	"strconv"
	"time"
)

// RTTMaxAge bounds the age of delivery observations and sampled session RTTs.
const RTTMaxAge = time.Minute

// NetworkDirection records observed packet delivery in one direction. relay
// fields identify the exact binding used by that direction, not a fallback or
// assigned relay. hop RTTs are independent samples, never parts of a summed RTT.
type NetworkDirection struct {
	Delivery                     string    `json:"delivery,omitempty"`
	ObservedAt                   time.Time `json:"observed_at,omitzero"`
	RelayServiceID               string    `json:"relay_service_id,omitempty"`
	RelayID                      string    `json:"relay_id,omitempty"`
	RelayRunID                   string    `json:"relay_run_id,omitempty"`
	RelayRegion                  string    `json:"relay_region,omitempty"`
	PublisherConnectionID        string    `json:"publisher_connection_id,omitempty"`
	ConnectionSlot               uint8     `json:"connection_slot"`
	ConnectionAssignmentRevision uint64    `json:"connection_assignment_revision,omitempty,string"`
	IngressRelayTransport        string    `json:"ingress_relay_transport,omitempty"`
	IngressRelayRTTMillis        float64   `json:"ingress_relay_rtt_ms,omitempty"`
	IngressRelayRTTObservedAt    time.Time `json:"ingress_relay_rtt_observed_at,omitzero"`
	ConnectorRelayTransport      string    `json:"connector_relay_transport,omitempty"`
	ConnectorRelayRTTMillis      float64   `json:"connector_relay_rtt_ms,omitempty"`
	ConnectorRelayRTTObservedAt  time.Time `json:"connector_relay_rtt_observed_at,omitzero"`
	RelayPublisherTransport      string    `json:"relay_publisher_transport,omitempty"`
	RelayPublisherRTTMillis      float64   `json:"relay_publisher_rtt_ms,omitempty"`
	RelayPublisherRTTObservedAt  time.Time `json:"relay_publisher_rtt_observed_at,omitzero"`
}

// NetworkPath is a value snapshot of one visitor connection. access is public
// or connector; each delivery direction is observed independently. publisher RTT
// measures the peer session end to end, not a relay hop or an individual request.
type NetworkPath struct {
	Version                uint32           `json:"version"`
	AccessPath             string           `json:"access_path,omitempty"`
	IngressID              string           `json:"ingress_id,omitempty"`
	IngressRunID           string           `json:"ingress_run_id,omitempty"`
	IngressRegion          string           `json:"ingress_region,omitempty"`
	ServiceID              string           `json:"service_id,omitempty"`
	ServiceRunID           string           `json:"service_run_id,omitempty"`
	VisitorConnectionID    string           `json:"visitor_connection_id,omitempty"`
	TraceParent            string           `json:"traceparent,omitempty"`
	ToPublisher            NetworkDirection `json:"to_publisher,omitzero"`
	FromPublisher          NetworkDirection `json:"from_publisher,omitzero"`
	PublisherRTTMillis     float64          `json:"publisher_rtt_ms,omitempty"`
	PublisherRTTObservedAt time.Time        `json:"publisher_rtt_observed_at,omitzero"`
}

type networkPathKey struct{}

// UnmarshalJSON keeps usable diagnostic fields when newer peers add fields or
// change an optional observation's representation.
func (p *NetworkPath) UnmarshalJSON(wire []byte) error {
	*p = NetworkPath{}
	var fields map[string]json.RawMessage
	if json.Unmarshal(wire, &fields) != nil {
		return nil
	}
	for name, target := range map[string]any{
		"version": &p.Version, "access_path": &p.AccessPath,
		"ingress_id": &p.IngressID, "ingress_run_id": &p.IngressRunID, "ingress_region": &p.IngressRegion,
		"service_id": &p.ServiceID, "service_run_id": &p.ServiceRunID,
		"visitor_connection_id": &p.VisitorConnectionID, "traceparent": &p.TraceParent,
		"to_publisher": &p.ToPublisher, "from_publisher": &p.FromPublisher,
	} {
		_ = json.Unmarshal(fields[name], target)
	}
	// version 1 stored the outer relay hop here, not the peer session RTT.
	// only version 2 establishes the end-to-end meaning of these fields.
	if p.Version == 2 {
		_ = json.Unmarshal(fields["publisher_rtt_ms"], &p.PublisherRTTMillis)
		_ = json.Unmarshal(fields["publisher_rtt_observed_at"], &p.PublisherRTTObservedAt)
	}
	return nil
}

// UnmarshalJSON keeps each direction independent when an optional field changes
// representation or a newer peer supplies an unknown observation.
func (d *NetworkDirection) UnmarshalJSON(wire []byte) error {
	*d = NetworkDirection{}
	var fields map[string]json.RawMessage
	if json.Unmarshal(wire, &fields) != nil {
		return nil
	}
	for name, target := range map[string]any{
		"delivery": &d.Delivery, "observed_at": &d.ObservedAt,
		"relay_service_id": &d.RelayServiceID, "relay_id": &d.RelayID, "relay_run_id": &d.RelayRunID,
		"relay_region": &d.RelayRegion, "publisher_connection_id": &d.PublisherConnectionID,
		"ingress_relay_transport": &d.IngressRelayTransport,
		"ingress_relay_rtt_ms":    &d.IngressRelayRTTMillis, "ingress_relay_rtt_observed_at": &d.IngressRelayRTTObservedAt,
		"connector_relay_transport": &d.ConnectorRelayTransport,
		"connector_relay_rtt_ms":    &d.ConnectorRelayRTTMillis, "connector_relay_rtt_observed_at": &d.ConnectorRelayRTTObservedAt,
		"relay_publisher_transport": &d.RelayPublisherTransport,
		"relay_publisher_rtt_ms":    &d.RelayPublisherRTTMillis, "relay_publisher_rtt_observed_at": &d.RelayPublisherRTTObservedAt,
	} {
		_ = json.Unmarshal(fields[name], target)
	}
	// a missing or invalid slot is not an observation of slot zero.
	var slot *uint8
	var revision string
	hasSlot := json.Unmarshal(fields["connection_slot"], &slot) == nil && slot != nil && *slot <= 1
	if hasSlot {
		d.ConnectionSlot = *slot
	}
	if hasSlot && json.Unmarshal(fields["connection_assignment_revision"], &revision) == nil {
		if value, err := strconv.ParseUint(revision, 10, 64); err == nil {
			d.ConnectionAssignmentRevision = value
		}
	}
	return nil
}

func WithNetworkPath(ctx context.Context, path NetworkPath) context.Context {
	return context.WithValue(ctx, networkPathKey{}, path)
}

func NetworkPathFromContext(ctx context.Context) (NetworkPath, bool) {
	if source, ok := ctx.Value(networkPathKey{}).(func() NetworkPath); ok {
		return source(), true
	}
	path, ok := ctx.Value(networkPathKey{}).(NetworkPath)
	return path, ok
}

func WithNetworkPathSource(ctx context.Context, source func() NetworkPath) context.Context {
	return context.WithValue(ctx, networkPathKey{}, source)
}
