package peer

import "github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"

// packet observations describe the carrier that did the work. an enqueue is
// not a send, a probe is not application traffic, and neither implies delivery.
// observers can run concurrently, must not block and never receive packet data.
type PacketObserver func(PacketEvent)

type PacketEvent struct {
	Carrier PacketCarrier
	Path    uint8 // RelayA, RelayB or Direct on the observed registration
	Stage   PacketStage
	Kind    tunnelv1.PeerPacketKind
	Bytes   int // inner packet bytes, excluding authentication and framing
}

type PacketCarrier uint8

const (
	DirectUDP PacketCarrier = iota
	RelayUDP
	RelayWSS
)

type PacketStage uint8

const (
	Attempted PacketStage = iota
	Submitted
	Received
	SendDropped
	ReceiveDropped
)

func (observe PacketObserver) packet(carrier PacketCarrier, stage PacketStage, p tunnelv1.PeerPacket) {
	if observe != nil {
		observe(PacketEvent{carrier, p.Path, stage, p.Kind, len(p.Payload)})
	}
}

// endpoint queues sit outside the carrier queues. attribute an overflow only
// to the installed revision, never to the carrier that replaced it.
func (r carrierRevision) packetCarrier(index int) (PacketCarrier, bool) {
	if r.slot == nil {
		return 0, false
	}
	r.slot.mu.Lock()
	defer r.slot.mu.Unlock()
	if r.slot.closed || r.slot.revision != r.revision || r.slot.current == nil {
		return 0, false
	}
	if index == Direct {
		return DirectUDP, true
	}
	if _, ok := r.slot.current.carrier.(*SharedDatagramCarrier); ok {
		return RelayUDP, true
	}
	if r.slot.current.stream() != nil {
		return RelayWSS, true
	}
	return 0, false
}
