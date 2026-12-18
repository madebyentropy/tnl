//go:build !linux

package peer

// quic-go uses UDP_SEGMENT only on Linux. other platforms use PacketConn.
func (*SessionTransport) useSocket(*Socket) {}
