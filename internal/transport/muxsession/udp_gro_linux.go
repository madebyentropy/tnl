package muxsession

import (
	"encoding/binary"
	"errors"
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Linux may return several UDP packets in one receive (UDP_GRO). only
// the socket's reader owns this storage, at most four 64 KiB receives
// per socket. drain the remainder before reading again. never retain
// quic-go's buffers or pass a combined packet to a policy or dispatcher.
type udpGroups struct {
	messages     [4]ipv4.Message
	next, end    int
	offset, size int
}

func newUDPGroups() *udpGroups {
	g := new(udpGroups)
	for i := range g.messages {
		g.messages[i].Buffers = [][]byte{make([]byte, sourceQUICPacketBytes)}
		g.messages[i].OOB = make([]byte, sourceQUICOOBBytes+unix.CmsgSpace(4))
	}
	return g
}

func (r *linuxUDPReader) readGroups(ms []ipv4.Message, flags int) (int, error) {
	// the sole physical reader always consumes the next available
	// packets. a peek at the descriptor would skip the buffered suffix.
	if flags != 0 {
		return 0, unix.EINVAL
	}
	g := r.groups
	for {
		if g.next == g.end {
			n, err := r.batch(g.messages[:])
			if errors.Is(err, errors.ErrUnsupported) {
				// a single recvmsg can still contain an entire group. keep
				// the split here, below the socket's normal fallback.
				m := &g.messages[0]
				m.N, m.NN, m.Flags, m.Addr, err = r.socket.ReadMsgUDP(m.Buffers[0], m.OOB)
				n = 1
			}
			if err != nil {
				return 0, err
			}
			g.next, g.end = 0, n
		}
		if n := g.take(ms[:min(len(ms), DatagramBurst)]); n != 0 {
			return n, nil
		}
	}
}

func (g *udpGroups) take(ms []ipv4.Message) int {
	n := 0
	for n < len(ms) && g.next < g.end {
		m := &g.messages[g.next]
		if g.offset == 0 {
			size, ok := groupSize(m)
			if !ok {
				// missing boundaries cannot safely be inferred from the data.
				g.next++
				continue
			}
			g.size = size
		}
		end := min(g.offset+g.size, m.N)
		wire := m.Buffers[0][g.offset:end]
		dst := &ms[n]
		dst.Addr, dst.Flags = m.Addr, m.Flags
		// a group can contain both local and QUIC packets. never expose a
		// cached address or one still needed by another packet to quic-go.
		if g.size < m.N && wire[0]&0xc0 != 0 {
			dst.Addr = net.UDPAddrFromAddrPort(m.Addr.(*net.UDPAddr).AddrPort())
		}
		dst.N = 0
		for _, b := range dst.Buffers {
			dst.N += copy(b, wire[dst.N:])
		}
		dst.NN = copy(dst.OOB, m.OOB[:m.NN])
		if dst.N < len(wire) {
			dst.Flags |= unix.MSG_TRUNC
		}
		if dst.NN < m.NN {
			dst.Flags |= unix.MSG_CTRUNC
		}
		n++
		g.offset = end
		if end == m.N {
			g.next++
			g.offset = 0
		}
	}
	return n
}

// remove only the Linux grouping information. each packet keeps the
// original source, destination interface, ECN and other socket metadata.
func groupSize(m *ipv4.Message) (int, bool) {
	if m.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return 0, false
	}
	size := m.N
	found := false
	for control := m.OOB[:m.NN]; len(control) > 0; {
		h, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0, false
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_GRO {
			if found || len(data) != 4 {
				return 0, false
			}
			size = int(binary.NativeEndian.Uint32(data))
			if size <= 0 || size > m.N {
				return 0, false
			}
			found = true
			m.NN -= len(control) - len(rest)
			control = control[:copy(control, rest)]
			continue
		}
		control = rest
	}
	return size, true
}
