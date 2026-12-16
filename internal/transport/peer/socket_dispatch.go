//go:build !js || !wasm

package peer

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"github.com/pion/stun/v4"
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
	relay    *muxsession.RelaySocket
	ice      *socketICEMux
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
		for i := 0; i < n; i++ {
			if p.relay != nil {
				if count := p.relay.DispatchReady(messages[i:n]); count != 0 {
					i += count - 1
					continue
				}
			}
			if p.ice != nil && n-i > 1 {
				if count := p.ice.dispatchReady(messages[i:n]); count != 0 {
					i += count - 1
					continue
				}
			}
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

// authenticate a bounded prefix for the same remote. every packet must
// resolve independently to exactly one agent. release candidate input locks
// during authentication, and never consume a STUN, relay or QUIC packet here.
func (m *socketICEMux) dispatchReady(messages []ipv4.Message) int {
	remote, ok := iceRemote(messages[0].Addr)
	if !ok {
		return 0
	}
	var frames [directBurst][]byte
	var owner *icePacketConn
	count, consumed, depth, limit := 0, 0, 0, 0
	m.mu.Lock()
	if !m.closed {
		for i := range min(len(messages), len(frames)) {
			msg := &messages[i]
			b := msg.Buffers[0][:msg.N]
			if len(b) == 0 || len(b) > iceSocketPacketBytes || b[0]&0xc0 != 0 || stun.IsMessage(b) {
				break
			}
			if i != 0 {
				if next, valid := iceRemote(msg.Addr); !valid || next != remote {
					break
				}
				if _, relay := tunnelv1.RelayUDPHandle(b); relay {
					break
				}
			}
			consumed++
			c, data := m.recipientLocked(b, remote)
			if c == nil {
				continue
			}
			if owner != c && count != 0 {
				owner.enqueuePacketsLocked(frames[:count], remote)
				count = 0
			}
			owner, frames[count] = c, data
			count++
		}
		if count > 0 {
			depth, limit = owner.enqueuePacketsLocked(frames[:count], remote)
		}
	}
	m.mu.Unlock()
	if depth > 0 {
		yieldPacketBurst(depth, limit)
	}
	return consumed
}

func (p *socketPacketDispatchOOB) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	return p.oob.WriteMsgUDP(b, oob, addr)
}
