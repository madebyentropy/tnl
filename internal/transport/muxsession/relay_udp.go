package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// RelaySocket is shared by the sessions on one physical socket. its only
// reader is the socket dispatcher. registration never starts a second reader.
type RelaySocket struct {
	write    func([]byte, net.Addr) (int, error)
	batch    func([]ipv4.Message, int) (int, error)
	oob      quic.OOBCapablePacketConn
	mu       sync.RWMutex
	sessions map[tunnelv1.RelayHandle]*relayUDP
	drops    atomic.Uint64
}

func NewRelaySocket(packet net.PacketConn, write func([]byte, net.Addr) (int, error)) *RelaySocket {
	s := &RelaySocket{write: write, sessions: make(map[tunnelv1.RelayHandle]*relayUDP)}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		// never unwrap a packet policy to reach the underlying descriptor.
		switch c := packet.(type) {
		case *net.UDPConn:
			s.batch = UDPBatchWriter(c)
		case interface {
			WriteBatch([]ipv4.Message, int) (int, error)
		}:
			s.batch = c.WriteBatch
		}
	}
	if addr, ok := packet.LocalAddr().(*net.UDPAddr); ok && addr.IP.IsUnspecified() {
		s.oob, _ = packet.(quic.OOBCapablePacketConn)
	}
	return s
}

type relayUDP struct {
	conn     *quic.Conn
	ip       netip.Addr
	reader   *tunnelv1.RelayReader
	writer   *tunnelv1.RelayWriter
	socket   *RelaySocket
	reply    []byte
	in       chan *DatagramBuffer
	writing  chan struct{}
	wire     [tunnelv1.MaxRelayUDPBytes]byte
	burst    *relayBurst
	released chan struct{}
}

type relayBurst struct {
	wire     [DatagramBurst][tunnelv1.MaxRelayUDPBytes]byte
	buffers  [DatagramBurst][]byte
	messages [DatagramBurst]ipv4.Message
}

// a single receiver owns the decrypted bytes through dispatch and consumption.
// ReceiveDatagram transfers the backing storage to its caller instead of
// returning it to the pool. queue owners can release it after the last use.
type DatagramBuffer struct {
	data [tunnelv1.MaxWholeRelayBytes]byte
	n    int
}

var receivedDatagrams = sync.Pool{New: func() any { return new(DatagramBuffer) }}

func (b *DatagramBuffer) Release() {
	if b != nil {
		receivedDatagrams.Put(b)
	}
}

// ReceiveOwnedDatagram works with both native sessions and borrowed transports
// whose ReceiveDatagram already transfers a standalone byte slice.
func ReceiveOwnedDatagram(ctx context.Context, s DatagramSession) ([]byte, *DatagramBuffer, error) {
	if native, ok := s.(interface {
		ReceiveOwnedDatagram(context.Context) ([]byte, *DatagramBuffer, error)
	}); ok {
		return native.ReceiveOwnedDatagram(ctx)
	}
	b, err := s.ReceiveDatagram(ctx)
	return b, nil, err
}

func (s *RelaySocket) attach(conn *quic.Conn, server bool) (*relayUDP, error) {
	state := conn.ConnectionState().TLS
	addr, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.NegotiatedProtocol != ALPN {
		return nil, errors.New("muxsession: protected UDP requires a completed hybrid relay handshake")
	}
	material, err := state.ExportKeyingMaterial(tunnelv1.RelayExporter, nil, tunnelv1.RelayKeyBytes)
	if err != nil {
		return nil, err
	}
	id, writer, reader, err := tunnelv1.NewRelayRecords(material, server)
	clear(material)
	if err != nil {
		return nil, err
	}
	p := &relayUDP{conn: conn, ip: addr.AddrPort().Addr().Unmap(), reader: reader, writer: writer,
		socket: s, in: make(chan *DatagramBuffer, 128), writing: make(chan struct{}, 1), released: make(chan struct{})}
	// a wildcard listener may serve several local addresses. use the address
	// selected by the management handshake, never data from a received record.
	if local, ok := conn.LocalAddr().(*net.UDPAddr); server && s.oob != nil && ok && !local.IP.IsUnspecified() {
		if ip := local.IP.To4(); ip != nil {
			p.reply = (&ipv4.ControlMessage{Src: ip}).Marshal()
		} else {
			p.reply = (&ipv6.ControlMessage{Src: local.IP}).Marshal()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[id] != nil {
		return nil, errors.New("muxsession: duplicate relay UDP registration")
	}
	s.sessions[id] = p
	context.AfterFunc(conn.Context(), func() {
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		for {
			select {
			case buf := <-p.in:
				buf.Release()
			default:
				close(p.released)
				return
			}
		}
	})
	return p, nil
}

// QueueDrops counts authenticated records lost before pair dispatch. this
// queue belongs to the management session and has no per-pair attribution.
func (s *RelaySocket) QueueDrops() uint64 { return s.drops.Load() }

func (s *RelaySocket) Dispatch(wire []byte, source netip.AddrPort) bool {
	id, ok := tunnelv1.RelayUDPHandle(wire)
	if !ok {
		return false
	}
	s.mu.RLock()
	p := s.sessions[id]
	if p != nil && source.Addr().Unmap() == p.ip && p.conn.Context().Err() == nil {
		// never learn a destination from this packet. only the authenticated
		// management connection can validate a same-IP port change.
		buf := receivedDatagrams.Get().(*DatagramBuffer)
		if payload, err := p.reader.OpenTo(buf.data[:0], wire); err == nil {
			buf.n = len(payload)
			// consume the record number even on overflow. a later copy
			// must not become deliverable when the reader catches up.
			select {
			case p.in <- buf:
			default:
				s.drops.Add(1)
				buf.Release()
			}
		} else {
			buf.Release()
		}
	}
	s.mu.RUnlock()
	return true
}

func (p *relayUDP) send(ctx context.Context, payload []byte) (bool, error) {
	remote, ok := p.conn.RemoteAddr().(*net.UDPAddr)
	if !ok || remote.AddrPort().Addr().Unmap() != p.ip || p.conn.Context().Err() != nil {
		return false, ErrClosed
	}
	wire, err := p.writer.Seal(p.wire[:], payload)
	if err != nil {
		return false, err
	}
	return p.write(ctx, wire, remote)
}

// a socket wrapper can report a complete datagram and an independent
// error together. count the submission and still return the failure.
func (p *relayUDP) write(ctx context.Context, wire []byte, remote *net.UDPAddr) (bool, error) {
	if err := context.Cause(ctx); err != nil {
		return false, err
	}
	var err error
	var n int
	if len(p.reply) != 0 {
		n, _, err = p.socket.oob.WriteMsgUDP(wire, p.reply, remote)
	} else {
		n, err = p.socket.write(wire, remote)
	}
	if err != nil {
		return n == len(wire), relayWriteError(err)
	}
	if n != len(wire) {
		return false, io.ErrShortWrite
	}
	return true, nil
}

// a full socket queue is a local packet drop, not a lost session. let
// inner QUIC recover without stalling the other registrations on this socket.
var ErrDatagramCongestion = errors.New("muxsession: UDP send queue full")

func relayWriteError(err error) error {
	if failure.OnlyAny(err, syscall.EAGAIN, syscall.ENOBUFS) {
		return ErrDatagramCongestion
	}
	if failure.Only(err, syscall.EMSGSIZE) {
		return &quic.DatagramTooLargeError{}
	}
	return err
}

func (p *relayUDP) sendBatch(ctx context.Context, payloads [][]byte) (int, error) {
	remote, ok := p.conn.RemoteAddr().(*net.UDPAddr)
	if !ok || remote.AddrPort().Addr().Unmap() != p.ip || p.conn.Context().Err() != nil {
		return 0, ErrClosed
	}
	if p.burst == nil {
		p.burst = new(relayBurst)
	}
	b := p.burst
	for i, payload := range payloads {
		wire, err := p.writer.Seal(b.wire[i][:], payload)
		if err != nil {
			return 0, err
		}
		b.buffers[i] = wire
		b.messages[i] = ipv4.Message{Buffers: b.buffers[i : i+1 : i+1], Addr: remote, OOB: p.reply}
	}
	// sendmmsg may stop at a partial prefix without an error. keep the
	// untouched suffix nonblocking and preserve its original record numbers.
	sent := 0
	batch := p.socket.batch
	for sent < len(payloads) {
		if err := context.Cause(ctx); err != nil {
			return sent, err
		}
		if p.conn.Context().Err() != nil {
			return sent, ErrClosed
		}
		if batch == nil {
			accepted, err := p.write(ctx, b.buffers[sent], remote)
			if accepted {
				sent++
			}
			if err != nil {
				return sent, err
			}
			continue
		}
		messages := b.messages[sent:len(payloads)]
		n, err := batch(messages, relayBatchFlags)
		if n == 0 && err == errors.ErrUnsupported {
			// only the socket policy can opt out of batched writes.
			batch = nil
			continue
		}
		if n <= 0 && err != nil {
			// Linux sendmmsg returns -1 on a failed syscall.
			return sent, relayWriteError(err)
		}
		if n <= 0 || n > len(messages) {
			return sent, errors.Join(io.ErrShortWrite, err)
		}
		for i := range n {
			if messages[i].N != len(b.buffers[sent+i]) {
				return sent + i, errors.Join(io.ErrShortWrite, err)
			}
		}
		sent += n
		if err != nil {
			return sent, relayWriteError(err)
		}
	}
	return sent, nil
}

// plain QUIC transports have no ICE or source dispatcher. split their
// non-QUIC view once, keeping discovery independent of session lifetimes.
type relayPacketView struct {
	once      sync.Once
	socket    *RelaySocket
	discovery chan relayDiscovery
	done      chan struct{}
}

type relayDiscovery struct {
	payload []byte
	addr    net.Addr
}

func (v *relayPacketView) start(t *quic.Transport) *RelaySocket {
	v.once.Do(func() {
		v.socket = NewRelaySocket(t.Conn, t.WriteTo)
		v.discovery = make(chan relayDiscovery, sourceNonQUICQueue)
		v.done = make(chan struct{})
		// initialize quic-go's lazy dispatch before advertising the session.
		init, cancel := context.WithCancel(context.Background())
		cancel()
		_, _, _ = t.ReadNonQUICPacket(init, nil)
		go func() {
			defer close(v.done)
			buf := make([]byte, sourceNonQUICPacketBytes)
			for {
				n, addr, err := t.ReadNonQUICPacket(context.Background(), buf)
				if err != nil {
					return
				}
				udp, ok := addr.(*net.UDPAddr)
				if ok && v.socket.Dispatch(buf[:n], udp.AddrPort()) {
					continue
				}
				if len(v.discovery) < cap(v.discovery) {
					v.discovery <- relayDiscovery{append([]byte(nil), buf[:n]...), addr}
				}
			}
		}()
	})
	return v.socket
}

func (v *relayPacketView) borrow(ctx context.Context, t *quic.Transport) net.PacketConn {
	v.start(t)
	return newNonQUICPacketConn(ctx, t.Conn.LocalAddr(), func(ctx context.Context, b []byte) (int, net.Addr, error) {
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		case <-v.done:
			return 0, nil, net.ErrClosed
		case p := <-v.discovery:
			return copy(b, p.payload), p.addr, nil
		}
	}, t.WriteTo)
}

func (v *relayPacketView) join() {
	v.once.Do(func() {})
	if v.done != nil {
		<-v.done
	}
}
