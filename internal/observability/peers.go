package observability

// PeerSnapshot counts shared public delivery resources, not application bytes
// or relay visitor slots. setup attempts are included until their owner joins.
type PeerSnapshot struct {
	Peers           int64
	Visitors        int64
	HealthyCarriers int64
}

func (m *Metrics) RegisterIngressPeers(source func() PeerSnapshot) {
	if m == nil {
		return
	}
	m.gaugeFunc("tnl_ingress_shared_peers", "Shared ingress-publisher peers, including setup and retirement.", func() float64 { return float64(source().Peers) })
	m.gaugeFunc("tnl_ingress_shared_peer_visitors", "Visitor reservations held by shared ingress-publisher peers.", func() float64 { return float64(source().Visitors) })
	m.gaugeFunc("tnl_ingress_shared_peer_healthy_carriers", "Relay carriers with recent authenticated peer health evidence.", func() float64 { return float64(source().HealthyCarriers) })
}
