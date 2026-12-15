package service

import (
	"fmt"
	"math"
	"strconv"

	"github.com/madebyentropy/tnl/internal/transport/tunnel"
)

// ResourceLimits bounds live work in one service run. zero fields select defaults.
// retired peer records are retained until their authority and replay deadlines;
// they never consume live peer admission or evict another peer.
type ResourceLimits struct {
	// IngressPeers bounds distinct ingress process peers, including setup and
	// retirement until joined. excess peers receive capacity_exceeded.
	IngressPeers      int                       `json:"ingress_peers,omitempty"`
	Streams           int                       `json:"streams,omitempty"`
	ConnectorPeers    int                       `json:"connector_peers,omitempty"`
	ConnectorWorkers  int                       `json:"connector_workers,omitempty"`
	ConnectorPending  int                       `json:"connector_pending,omitempty"`
	HTTPPending       int                       `json:"http_pending,omitempty"`
	HTTPPendingRelay  int                       `json:"http_pending_relay,omitempty"`
	HTTPPendingSource int                       `json:"http_pending_source,omitempty"`
	Connector         tunnel.ConnectorResources `json:"connector,omitempty"`
}

// Resolve captures process settings once before the run starts. explicit fields
// override the environment; nil lookup uses only explicit fields and defaults.
func (r ResourceLimits) Resolve(lookup func(string) (string, bool)) (ResourceLimits, error) {
	for _, field := range []struct {
		name     string
		value    *int
		fallback int
	}{
		{"STREAMS", &r.Streams, defaultStreamCapacity},
		{"INGRESS_PEERS", &r.IngressPeers, 64},
		{"CONNECTOR_PEERS", &r.ConnectorPeers, 256},
		{"CONNECTOR_WORKERS", &r.ConnectorWorkers, 8},
		{"CONNECTOR_PENDING", &r.ConnectorPending, 1024},
		{"HTTP_PENDING", &r.HTTPPending, 1024},
		{"HTTP_PENDING_RELAY", &r.HTTPPendingRelay, 512},
		{"HTTP_PENDING_SOURCE", &r.HTTPPendingSource, 128},
	} {
		name := "TNL_PUBLISHER_" + field.name
		if *field.value == 0 && lookup != nil {
			if text, found := lookup(name); found {
				value, err := strconv.Atoi(text)
				if err != nil || value <= 0 {
					return r, fmt.Errorf("%s must be a positive integer", name)
				}
				*field.value = value
			}
		}
		if *field.value < 0 {
			return r, fmt.Errorf("%s must be positive", name)
		}
		if *field.value == 0 {
			*field.value = field.fallback
		}
	}
	// the released control contract and database column support this range.
	if r.Streams > 1<<20 {
		return r, fmt.Errorf("publisher streams exceed the control protocol maximum of %d", 1<<20)
	}
	var err error
	r.Connector, err = r.Connector.Resolve(lookup, "TNL_PUBLISHER_CONNECTOR")
	return r, err
}

// RelayStreamCapacity includes live visitors, pending HTTP setups, connector
// carriers, and two control streams on each publisher connection. each ingress
// peer also needs its lifetime stream, its WSS packet stream, and one replacement
// bootstrap. activation retires the old pair before opening new packet traffic.
// other pending openings share this finite ceiling. either relay can carry the whole run;
// the result must fit both QUIC and yamux on the current platform.
func (r ResourceLimits) RelayStreamCapacity() (int, error) {
	r, err := r.Resolve(nil)
	if err != nil {
		return 0, err
	}
	maximum := min(uint64(^uint(0)>>1), uint64(math.MaxUint32))
	total := uint64(2)
	for _, count := range []int{r.Streams, min(r.HTTPPending, r.HTTPPendingRelay), r.ConnectorPeers, r.IngressPeers, r.IngressPeers, r.IngressPeers} {
		if uint64(count) > maximum-total {
			return 0, fmt.Errorf("publisher resource counts exceed the relay transport's stream range")
		}
		total += uint64(count)
	}
	return int(total), nil
}

func (b *Bound) resourceLimits() ResourceLimits {
	if b.resources.Streams == 0 {
		resolved, _ := b.resources.Resolve(nil)
		return resolved
	}
	return b.resources
}

// stopped peers continue to charge admission until their workers have joined.
// retained negative observations have already joined and carry no live charge.
func (b *Bound) livePeerCountLocked() int {
	count := 0
	for _, p := range b.connectorPeers {
		if p.preparationDone != nil {
			count++
			continue
		}
		select {
		case <-p.done:
		default:
			count++
		}
	}
	return count
}
