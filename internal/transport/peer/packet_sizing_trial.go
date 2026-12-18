//go:build tnlquictest

package peer

import (
	"flag"
	"sync/atomic"
	"testing"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

var packetSizeTrial = flag.Bool("tnl-quic-size-trial", true, "size ordinary inner QUIC packets for the last selected relay in test binaries")

// the QUIC run loop never waits for the endpoint or a carrier. a stale hint
// can cost a fragment or a short packet, but grants no permission to send.
type packetSizing struct {
	small atomic.Bool
}

func (s *packetSizing) configure(config *quic.Config) {
	if testing.Testing() && *packetSizeTrial {
		config.Preferred1RTTPacketSize = s.preferred
	}
}

func (s *packetSizing) preferred() uint16 {
	if s.reduced() {
		return tunnelv1.PeerFragmentBytes
	}
	return tunnelv1.MaxPeerPacketBytes
}

func (s *packetSizing) reduced() bool { return s.small.Load() }

func (s *packetSizing) preferSmall(small bool) {
	if testing.Testing() && *packetSizeTrial && s.small.Load() != small {
		s.small.Store(small)
	}
}
