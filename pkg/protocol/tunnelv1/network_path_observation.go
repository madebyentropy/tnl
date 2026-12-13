package tunnelv1

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

const MaxNetworkPathObservationBytes = 4096
const NetworkPathObservationMaxAge = time.Minute

// ConnectorObservationALPN opts into a separate diagnostic stream after the
// unchanged revision-2 permission handshake. peers offering only the original
// ALPN never receive an observation stream or additional control fields.
const ConnectorObservationALPN = "tnl-connector-observation-v1"

var ErrNetworkPathObservation = errors.New("tunnelv1: invalid network path observation")

// NetworkPathHop is one transport estimator sample, never a sum of other hops.
type NetworkPathHop struct {
	Transport  string    `json:"transport,omitempty"`
	RTTMillis  float64   `json:"rtt_ms,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
}

func NetworkPathTimeFresh(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now) && now.Sub(at) <= NetworkPathObservationMaxAge
}

func (h NetworkPathHop) Fresh(now time.Time) NetworkPathHop {
	if h.Transport != "quic" && h.Transport != "wss" {
		h.Transport = ""
	}
	if !NetworkPathTimeFresh(h.ObservedAt, now) || h.RTTMillis <= 0 || h.RTTMillis > 60_000 || math.IsNaN(h.RTTMillis) || math.IsInf(h.RTTMillis, 0) {
		h.RTTMillis, h.ObservedAt = 0, time.Time{}
	}
	return h
}

// NetworkPathRelay identifies the installed carrier, not an assigned fallback.
// CarrierRevision is the public peer's authenticated bootstrap revision; connector
// owners use the pair binding and locally fence the exact outer session instead.
type NetworkPathRelay struct {
	Connection         ServicePublisherConnectionRef `json:"connection"`
	RelayID            string                        `json:"relay_id"`
	RelayRunID         string                        `json:"relay_run_id"`
	RelayLeaseRevision uint64                        `json:"relay_lease_revision"`
	CarrierRevision    uint64                        `json:"carrier_revision,omitempty"`
	Region             string                        `json:"region,omitempty"`
	Hop                NetworkPathHop                `json:"hop"`
}

// NetworkPathObservation is authenticated by its enclosing peer session. role
// owners must compare its entire binding and relay references to current state.
// it reports the sender's selection and at most two independently measured first
// hops, allowing the receiver's return direction to select the other relay.
type NetworkPathObservation struct {
	Version           uint32             `json:"version"`
	Number            uint64             `json:"number"`
	AccessPath        string             `json:"access_path"`
	ServiceID         string             `json:"service_id"`
	ServiceRunID      string             `json:"service_run_id"`
	PeerID            string             `json:"peer_id"`
	BindingGeneration int64              `json:"binding_generation"`
	OperationID       string             `json:"operation_id,omitempty"`
	BindingChallenge  string             `json:"binding_challenge,omitempty"`
	ObservedAt        time.Time          `json:"observed_at"`
	Delivery          string             `json:"delivery,omitempty"`
	ConnectionSlot    *uint8             `json:"connection_slot,omitempty"`
	Relays            []NetworkPathRelay `json:"relays,omitempty"`
}

func (o NetworkPathObservation) Validate() error {
	prefix := "cpp_"
	if o.AccessPath == "public" {
		prefix = IngressPeerPrefix
	} else if o.AccessPath != "connector" {
		return ErrNetworkPathObservation
	}
	if o.Version != 1 || o.Number == 0 || !opaqueid.Valid(o.PeerID, prefix) ||
		!opaqueid.Valid(o.ServiceID, opaqueid.ServicePrefix) || !opaqueid.Valid(o.ServiceRunID, opaqueid.ServiceRunPrefix) ||
		o.BindingGeneration < 1 || o.ObservedAt.IsZero() || len(o.Relays) > 2 ||
		len(o.OperationID) > 64 || len(o.BindingChallenge) > 64 ||
		o.Delivery != "" && o.Delivery != "direct" && o.Delivery != "relay" {
		return ErrNetworkPathObservation
	}
	if (o.Delivery == "relay") != (o.ConnectionSlot != nil) || o.ConnectionSlot != nil && *o.ConnectionSlot > 1 {
		return ErrNetworkPathObservation
	}
	var seen [2]bool
	for _, relay := range o.Relays {
		c := relay.Connection
		if c.Validate() != nil || c.ServiceID != o.ServiceID || c.ServiceRunID != o.ServiceRunID ||
			len(relay.RelayID) == 0 || len(relay.RelayID) > 256 || !opaqueid.Valid(relay.RelayRunID, opaqueid.RelayRunPrefix) ||
			relay.RelayLeaseRevision == 0 || len(relay.Region) > 63 || seen[c.ConnectionSlot] ||
			o.AccessPath == "public" && relay.CarrierRevision == 0 {
			return ErrNetworkPathObservation
		}
		seen[c.ConnectionSlot] = true
	}
	if o.ConnectionSlot != nil && !seen[*o.ConnectionSlot] {
		return ErrNetworkPathObservation
	}
	return nil
}

// Fresh returns an independent value, retaining each hop's own timestamp.
func (o NetworkPathObservation) Fresh(now time.Time) (NetworkPathObservation, bool) {
	if o.Validate() != nil || !NetworkPathTimeFresh(o.ObservedAt, now) {
		return NetworkPathObservation{}, false
	}
	o.Relays = append([]NetworkPathRelay(nil), o.Relays...)
	if o.ConnectionSlot != nil {
		slot := *o.ConnectionSlot
		o.ConnectionSlot = &slot
	}
	for i := range o.Relays {
		o.Relays[i].Hop = o.Relays[i].Hop.Fresh(now)
	}
	return o, true
}

func WriteNetworkPathObservation(w io.Writer, o NetworkPathObservation) error {
	if err := o.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, o, MaxNetworkPathObservationBytes)
}

func ReadNetworkPathObservation(r io.Reader) (NetworkPathObservation, error) {
	payload, err := readFramePayload(r, MaxNetworkPathObservationBytes)
	if err != nil {
		return NetworkPathObservation{}, err
	}
	var o NetworkPathObservation
	if json.Unmarshal(payload, &o) != nil || o.Validate() != nil {
		return NetworkPathObservation{}, ErrNetworkPathObservation
	}
	return o, nil
}
