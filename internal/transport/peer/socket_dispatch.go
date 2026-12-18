//go:build !js || !wasm

package peer

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

// socketPacketDispatch sends non-quic packets straight to the existing bounded
// ice queues on the physical reader. a second, socket-wide queue would drop
// unrelated peers' packets before their individual admission and queue bounds.
// dispatch is installed before the transport starts and must not wait for I/O.
type socketPacketDispatch struct {
	net.PacketConn
	dispatch func([]byte, netip.AddrPort)
}

func (p *socketPacketDispatch) consume(b []byte, addr net.Addr) bool {
	if len(b) == 0 || b[0]&0xc0 != 0 {
		return false
	}
	if remote, ok := iceRemote(addr); ok && len(b) <= iceSocketPacketBytes {
		p.dispatch(b, remote)
	}
	return true
}

func (p *socketPacketDispatch) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err != nil || !p.consume(b[:n], addr) {
			return n, addr, err
		}
	}
}

func (p *socketPacketDispatch) packetConn() net.PacketConn {
	if oob, ok := p.PacketConn.(quic.OOBCapablePacketConn); ok {
		batch, ok := p.PacketConn.(interface {
			ReadBatch([]ipv4.Message, int) (int, error)
		})
		udp, original := p.PacketConn.(*net.UDPConn)
		var readBatch func([]ipv4.Message, int) (int, error)
		switch {
		case ok:
			readBatch = batch.ReadBatch
		case original:
			readBatch = muxsession.UDPBatchReader(udp)
		}
		return &socketPacketDispatchOOB{socketPacketDispatch: p, oob: oob, batch: readBatch}
	}
	// allow path MTU discovery on sockets that expose configuration but
	// require every packet to go through ReadFrom and WriteTo.
	if conn, ok := p.PacketConn.(syscall.Conn); ok {
		return struct {
			*socketPacketDispatch
			syscall.Conn
		}{p, conn}
	}
	return p
}

// preserve packet-info, ecn, gso, and batched reads. the explicit ReadBatch
// prevents quic-go from unwrapping SyscallConn and bypassing dispatch.
type socketPacketDispatchOOB struct {
	*socketPacketDispatch
	oob   quic.OOBCapablePacketConn
	batch func([]ipv4.Message, int) (int, error)
}

var _ quic.OOBCapablePacketConn = (*socketPacketDispatchOOB)(nil)

func (p *socketPacketDispatchOOB) SyscallConn() (syscall.RawConn, error) {
	return p.oob.SyscallConn()
}

func (p *socketPacketDispatchOOB) SetReadBuffer(size int) error {
	return p.oob.SetReadBuffer(size)
}

func (p *socketPacketDispatchOOB) SetWriteBuffer(size int) error {
	if socket, ok := p.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return socket.SetWriteBuffer(size)
	}
	return errors.ErrUnsupported
}

func (p *socketPacketDispatchOOB) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		n, nn, flags, addr, err := p.oob.ReadMsgUDP(b, oob)
		if err != nil || !p.consume(b[:n], addr) {
			return n, nn, flags, addr, err
		}
	}
}

func (p *socketPacketDispatchOOB) ReadBatch(messages []ipv4.Message, flags int) (int, error) {
	if len(messages) == 0 {
		return 0, nil
	}
	// quic-go supplies one payload buffer per message. retain those buffers
	// in their original slots: its packet-pool ownership is indexed by slot.
	for _, message := range messages {
		if len(message.Buffers) != 1 {
			return 0, ErrConfiguration
		}
	}
	for {
		if p.batch == nil {
			m := &messages[0]
			n, nn, flags, addr, err := p.ReadMsgUDP(m.Buffers[0], m.OOB)
			if err != nil {
				return 0, err
			}
			m.N, m.NN, m.Flags, m.Addr = n, nn, flags, addr
			return 1, nil
		}
		n, err := p.batch(messages, flags)
		if n == 0 && errors.Is(err, errors.ErrUnsupported) {
			p.batch = nil
			continue
		}
		kept := 0
		for i := range n {
			message := &messages[i]
			if p.consume(message.Buffers[0][:message.N], message.Addr) {
				continue
			}
			if kept != i {
				destination := &messages[kept]
				destination.N = copy(destination.Buffers[0], message.Buffers[0][:message.N])
				destination.NN = copy(destination.OOB, message.OOB[:message.NN])
				destination.Addr, destination.Flags = message.Addr, message.Flags
			}
			kept++
		}
		if kept != 0 || err != nil {
			return kept, err
		}
	}
}

func (p *socketPacketDispatchOOB) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	return p.oob.WriteMsgUDP(b, oob, addr)
}
