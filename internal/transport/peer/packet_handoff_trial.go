//go:build tnlquicownership

package peer

import (
	"flag"
	"testing"

	quic "github.com/quic-go/quic-go"
)

var packetHandoffTrial = flag.Bool("tnl-quic-owned-reads", false, "transfer verified packet storage to inner QUIC in test binaries")

type packetHandoff struct {
	owned *quic.OwnedPacket
}

func (t *SessionTransport) configurePacketHandoff() {
	if testing.Testing() && *packetHandoffTrial {
		t.transport.ReadOwnedPackets = t.readOwnedPackets
	}
}

func (t *SessionTransport) readOwnedPackets(packets []quic.OwnedPacket) (int, error) {
	var dst [directBurst]packetDestination
	size := min(len(packets), len(dst))
	if size == 0 {
		return 0, ErrConfiguration
	}
	for i := range size {
		dst[i].owned = &packets[i]
	}
	n, err := t.packets.readInto(dst[:size])
	for i := range n {
		packets[i].RemoteAddr = t.remote
	}
	return n, err
}

// commitInput still holds the endpoint and carrier locks. clear only
// transferred owners: readInto releases stale packets and the rejected suffix.
func (h packetHandoff) take(p *queuedPacket) bool {
	if h.owned == nil {
		return false
	}
	h.owned.Data = p.data[:len(p.data):len(p.data)]
	h.owned.Owner, p.buffer = p.buffer, nil
	return true
}
