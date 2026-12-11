package relay

import "github.com/madebyentropy/tnl/internal/observability"

func (a *ForwardingAcceptor) PeerSnapshot() observability.RelayPeerSnapshot {
	a.peerMu.Lock()
	peers := make([]*servicePeerCarrier, 0, len(a.peerOwners))
	for p := range a.peerOwners {
		peers = append(peers, p)
	}
	a.peerMu.Unlock()
	snapshot := observability.RelayPeerSnapshot{Connections: int64(len(peers))}
	for _, p := range peers {
		p.mu.Lock()
		snapshot.Visitors += int64(len(p.visitors))
		p.mu.Unlock()
	}
	return snapshot
}
