package muxsession

import (
	"net"
	"syscall"
	"time"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

// retain quic-go's per-connection packet-info handling while every read still
// passes through the source fence. SyscallConn is only for socket configuration;
// ReadBatch prevents quic-go from unwrapping it to read the physical descriptor.
type sourceQUICOOBSocket struct{ *sourceQUICSocket }

var _ quic.OOBCapablePacketConn = (*sourceQUICOOBSocket)(nil)

func (p *sourceQUICSocket) packetConn() net.PacketConn {
	if p.owner.oob != nil {
		return &sourceQUICOOBSocket{p}
	}
	return p
}

func (p *sourceQUICOOBSocket) SyscallConn() (syscall.RawConn, error) {
	return p.owner.oob.SyscallConn()
}

func (p *sourceQUICOOBSocket) ReadMsgUDP(buffer, oob []byte) (int, int, int, *net.UDPAddr, error) {
	packet, err := p.readPacket()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	n, nn := copy(buffer, packet.data), copy(oob, packet.oob)
	packet.release()
	return n, nn, packet.flags, packet.address, nil
}

func (p *sourceQUICOOBSocket) ReadBatch(messages []ipv4.Message, _ int) (int, error) {
	if len(messages) == 0 {
		return 0, nil
	}
	packet, err := p.readPacket()
	if err != nil {
		return 0, err
	}
	copySourceMessage(&messages[0], packet)
	// only the first packet can wait. take a bounded prefix already admitted
	// for this IP, keeping the original per-source and global byte budgets.
	n := 1
	if len(messages) == 1 || len(p.packets) == 0 {
		return n, nil
	}
	// charge the queued bytes until the copies finish, without holding
	// the shared listener lock across any caller-buffer copy.
	released := 0
	defer func() {
		p.owner.mu.Lock()
		p.owner.queuedBytes -= released
		p.owner.mu.Unlock()
	}()
	p.deadlineMu.Lock()
	until, changed := p.readDeadline, p.readChanged
	p.deadlineMu.Unlock()
	available := min(len(messages)-1, len(p.packets))
	for range available {
		if p.ctx.Err() != nil || !until.IsZero() && !time.Now().Before(until) {
			break
		}
		select {
		case <-changed:
			return n, nil
		case packet := <-p.packets:
			released += packet.size()
			copySourceMessage(&messages[n], packet)
			n++
		default:
			return n, nil
		}
	}
	return n, nil
}

func copySourceMessage(message *ipv4.Message, packet sourceQUICPacket) {
	message.N = 0
	for _, buffer := range message.Buffers {
		message.N += copy(buffer, packet.data[message.N:])
	}
	message.NN = copy(message.OOB, packet.oob)
	message.Flags, message.Addr = packet.flags, packet.address
	packet.release()
}

func (p *sourceQUICOOBSocket) WriteMsgUDP(buffer, oob []byte, address *net.UDPAddr) (int, int, error) {
	if err := p.checkDestination(address); err != nil {
		return 0, 0, err
	}
	return p.owner.oob.WriteMsgUDP(buffer, oob, address)
}
