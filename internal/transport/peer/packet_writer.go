//go:build !tnlquicfeedback || !tnlquicbatch

package peer

import "net"

type packetWrite struct{}
type frameSubmission struct{}

func (*SessionTransport) configurePacketWriter()                 {}
func (*Endpoint) wakePacketWriter()                              {}
func (packetWrite) track(packetPlan, []queuedFrame)              {}
func (packetWrite) waitLocked(*Endpoint, *path, packetPlan, int) {}
func (*deliveryDatagram) submitted()                             {}
func (*frameSubmission) discarded()                              {}

func writeRecords(conn net.Conn, data []byte, _ []queuedFrame, _, _ []int) (int, error) {
	return conn.Write(data)
}
