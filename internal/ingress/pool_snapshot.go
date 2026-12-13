package ingress

import (
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func (f *Forwarder) rejectPeerCapacity(resource string) error {
	if f.observeCapacityRejection != nil {
		f.observeCapacityRejection(resource)
	}
	return &tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded}
}

func (f *Forwarder) PoolSnapshot() observability.IngressPoolSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return observability.IngressPoolSnapshot{
		RelayConnections:     int64(len(f.sessionOwners)),
		RelayConnectionLimit: int64(f.relayConnectionLimit),
		PeerLimit:            int64(f.peerLimit),
	}
}
