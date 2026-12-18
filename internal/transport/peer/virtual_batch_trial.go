//go:build tnlquicbatch

package peer

import (
	"flag"
	"net"
	"testing"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

var virtualBatchTrial = flag.Bool("tnl-quic-virtual-batch", false, "group ready inner QUIC writes without a UDP socket in test binaries")

func (t *SessionTransport) configureVirtualBatch() {
	if testing.Testing() && *virtualBatchTrial {
		t.transport.WritePacketBatch = t.packets.writeVirtualBatch
	}
}

// a WSS-only endpoint has no kernel segmentation facility. the same packet
// planner still checks each segment and gives a short tail its own sequence.
func (e *Endpoint) writeVirtualBatch(data []byte, addr net.Addr, stride uint16) (int, error) {
	if addr != e.RemoteAddr() || len(data) == 0 || stride == 0 || stride > tunnelv1.MaxPeerPacketBytes || len(data) > 64*int(stride) {
		return 0, tunnelv1.ErrPeerPacket
	}
	return e.writePackets(data, int(stride))
}
