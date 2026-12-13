package observability

import "sync"

// ObserveRelayPeerTransfer counts the shared connection, not its visitors.
// raw relay bytes still include every copied peer frame exactly once.
func (m *Metrics) ObserveRelayPeerTransfer(toPublisher, toIngress int64, err error) {
	if m == nil {
		return
	}
	m.relayPeerCompletions.With(OutcomeKey.Dimension(ErrorOutcome(err))).Inc()
	m.observeRelayBytes(toPublisher, toIngress)
}

type IngressPoolSnapshot struct {
	RelayConnections, RelayConnectionLimit, PeerLimit int64
}

func (m *Metrics) RegisterIngressPool(source func() IngressPoolSnapshot) {
	if m == nil || source == nil {
		return
	}
	m.gaugeFunc("tnl_ingress_relay_connections", "Pooled connections to relay processes, including setup and retirement; shared peers and ordinary forwarding borrow them.", func() float64 {
		return float64(source().RelayConnections)
	})
	snapshot := source()
	m.SetCapacityLimit("ingress_shared_peers", snapshot.PeerLimit)
	m.SetCapacityLimit("ingress_relay_connections", snapshot.RelayConnectionLimit)
}

// PeerSnapshot counts shared public delivery resources, not application bytes
// or relay visitor slots. setup attempts are included until their owner joins.
type PeerSnapshot struct {
	Peers           int64
	Visitors        int64
	HealthyCarriers int64
}

type relayPeerSources struct {
	mu      sync.Mutex
	once    sync.Once
	sources []func() RelayPeerSnapshot
}

// RelayPeerSnapshot separates peer connections from visitor allowance. a visitor
// is charged on each usable relay; these counts do not reserve bandwidth.
type RelayPeerSnapshot struct {
	Connections int64
	Visitors    int64
}

func (m *Metrics) RegisterRelayPeers(source func() RelayPeerSnapshot) {
	if m == nil || source == nil {
		return
	}
	m.relayPeers.mu.Lock()
	m.relayPeers.sources = append(m.relayPeers.sources, source)
	m.relayPeers.mu.Unlock()
	m.relayPeers.once.Do(func() {
		m.gaugeFunc("tnl_relay_shared_peer_connections", "Authenticated ingress-publisher peer connections held by this process, including retirement.", func() float64 {
			return float64(m.relayPeerSnapshot().Connections)
		})
		m.gaugeFunc("tnl_relay_shared_peer_visitor_reservations", "Visitor allowances held by shared peer connections on this relay process; not bandwidth.", func() float64 {
			return float64(m.relayPeerSnapshot().Visitors)
		})
	})
}

func (m *Metrics) relayPeerSnapshot() (total RelayPeerSnapshot) {
	m.relayPeers.mu.Lock()
	sources := append([]func() RelayPeerSnapshot(nil), m.relayPeers.sources...)
	m.relayPeers.mu.Unlock()
	for _, source := range sources {
		snapshot := source()
		total.Connections += snapshot.Connections
		total.Visitors += snapshot.Visitors
	}
	return total
}

func (m *Metrics) RegisterIngressPeers(source func() PeerSnapshot) {
	if m == nil {
		return
	}
	m.gaugeFunc("tnl_ingress_shared_peers", "Shared ingress-publisher peers, including setup and retirement.", func() float64 { return float64(source().Peers) })
	m.gaugeFunc("tnl_ingress_shared_peer_visitors", "Visitor reservations held by shared ingress-publisher peers.", func() float64 { return float64(source().Visitors) })
	m.gaugeFunc("tnl_ingress_shared_peer_healthy_carriers", "Connections through relays with recent authenticated peer health evidence.", func() float64 { return float64(source().HealthyCarriers) })
}
