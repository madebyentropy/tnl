package peer

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// quic-go borrows the shared socket for buffer settings and capability
// discovery only. explicit ReadBatch keeps its reader off the descriptor.
// the private UDP address names one role to quic-go; it is never dialed or
// exposed as the session's address.
type sessionPacketConn struct {
	*Endpoint
	socket quic.OOBCapablePacketConn
	remote *net.UDPAddr
}

var _ quic.OOBCapablePacketConn = (*sessionPacketConn)(nil)

func (t *SessionTransport) useSocket(s *Socket) {
	socket, ok := s.packet.(quic.OOBCapablePacketConn)
	if !ok {
		return
	}
	if _, err := socket.SyscallConn(); err != nil {
		return
	}
	remote := &net.UDPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 2 - int(t.packets.config.Role)}
	t.remote = remote
	t.transport.Conn = &sessionPacketConn{Endpoint: t.packets, socket: socket, remote: remote}
}

func (c *sessionPacketConn) SyscallConn() (syscall.RawConn, error) { return c.socket.SyscallConn() }
func (c *sessionPacketConn) SetReadBuffer(n int) error             { return c.socket.SetReadBuffer(n) }
func (c *sessionPacketConn) SetWriteBuffer(n int) error {
	if s, ok := c.socket.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(n)
	}
	return errors.ErrUnsupported
}

func (c *sessionPacketConn) ReadMsgUDP(b, _ []byte) (int, int, int, *net.UDPAddr, error) {
	n, _, err := c.Endpoint.ReadFrom(b)
	return n, 0, 0, c.remote, err
}

// wait for the first current packet only. retain quic-go's buffers in
// their original slots, even if a stale carrier has queued a whole burst.
func (c *sessionPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if flags != 0 {
		return 0, errors.ErrUnsupported
	}
	if len(ms) == 0 {
		return 0, nil
	}
	for i := range ms {
		if len(ms[i].Buffers) != 1 {
			return 0, ErrConfiguration
		}
	}
	var dst [directBurst]packetDestination
	size := min(len(ms), len(dst))
	for i := range size {
		dst[i].data = ms[i].Buffers[0]
	}
	n, err := c.readInto(dst[:size])
	for i := range n {
		m := &ms[i]
		m.Addr, m.N, m.NN, m.Flags = c.remote, dst[i].n, 0, 0
	}
	return n, err
}

// a QUIC train is a sequence of independent inner datagrams. each takes
// the same path, authority, deadline and pacing checks as a single write.
// never retry a prefix, including a final packet accepted before a flush error.
func (c *sessionPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if addr == nil || addr.Port != 2-int(c.config.Role) || addr.Zone != "" || !addr.IP.Equal(net.IPv4zero) {
		return 0, 0, tunnelv1.ErrPeerPacket
	}
	size, err := sessionSegmentSize(oob, len(b))
	if err != nil {
		return 0, 0, err
	}
	sent, err := c.writePackets(b, size)
	if err != nil {
		return sent, 0, err
	}
	return sent, len(oob), nil
}

func sessionSegmentSize(oob []byte, length int) (int, error) {
	var size int
	var tos bool
	for len(oob) != 0 {
		if len(oob) < unix.CmsgLen(0) {
			return 0, tunnelv1.ErrPeerPacket
		}
		h, body, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0, tunnelv1.ErrPeerPacket
		}
		switch {
		case h.Level == unix.SOL_UDP && h.Type == unix.UDP_SEGMENT && len(body) == 2 && size == 0:
			size = int(binary.NativeEndian.Uint16(body))
			if size == 0 {
				return 0, tunnelv1.ErrPeerPacket
			}
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_TOS && len(body) == 1 && body[0] <= 3 && !tos:
			// paths can change or use WSS. do not propagate inner ECN
			// probes to a different hop or fabricate feedback on receive.
			tos = true
		default:
			return 0, tunnelv1.ErrPeerPacket
		}
		oob = rest
	}
	if size == 0 {
		size = length
	}
	// Linux UDP_SEGMENT admits at most 64 segments, including a short tail.
	if length == 0 || size > tunnelv1.MaxPeerPacketBytes || length > 64*size {
		return 0, tunnelv1.ErrPeerPacket
	}
	return size, nil
}
