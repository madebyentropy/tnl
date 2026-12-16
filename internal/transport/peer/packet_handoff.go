//go:build !tnlquicownership

package peer

type packetHandoff struct{}

func (packetHandoff) take(*queuedPacket) bool     { return false }
func (*SessionTransport) configurePacketHandoff() {}
