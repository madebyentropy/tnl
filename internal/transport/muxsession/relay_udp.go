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

// a burst contains only ready records for one physical session. registrations
// share it in round-robin order; no timer delays an interactive packet.
const DatagramBurst = 16

// DatagramCheck rechecks the exact [first,end) range before a physical
// submission, including after a writer wait or a partially accepted batch.
type DatagramCheck func(first, end int) bool

// DatagramSession carries protected UDP on an opted-in management session.
// one scheduler owns reception and submission. the role owns stream acceptance
// and session lifetime. a single packet is a batch of one.
type DatagramSession interface {
	SupportsDatagrams() bool
	// borrow packets and check through physical completion, even on cancellation.
	// return the exact submitted prefix, including on error.
	SendDatagrams(context.Context, [][]byte, DatagramCheck) (int, error)
	// transfer ownership of a ready prefix. an error transfers no records.
	ReceiveDatagrams(context.Context, []OwnedDatagram) (int, error)
}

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
	s := &RelaySocket{write: write, batch: PacketBatchWriter(packet), sessions: make(map[tunnelv1.RelayHandle]*relayUDP)}
	if addr, ok := packet.LocalAddr().(*net.UDPAddr); ok && addr.IP.IsUnspecified() {
		s.oob, _ = packet.(quic.OOBCapablePacketConn)
	}
	return s
}

// PacketBatchWriter selects the same physical write policy for direct and
// relayed UDP. never unwrap a packet policy to reach its descriptor.
func PacketBatchWriter(packet net.PacketConn) func([]ipv4.Message, int) (int, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return nil
	}
	switch c := packet.(type) {
	case *net.UDPConn:
		return UDPBatchWriter(c)
	case interface {
		WriteBatch([]ipv4.Message, int) (int, error)
	}:
		return c.WriteBatch
	}
	return nil
}

type relayUDP struct {
	conn     *quic.Conn
	ip       netip.Addr
	reader   *tunnelv1.RelayReader
	writer   *tunnelv1.RelayWriter
	socket   *RelaySocket
	reply    []byte
	in       *DatagramQueue[OwnedDatagram]
	writing  chan struct{}
	burst    *relayBurst
	released chan struct{}
}

type relayBurst struct {
	wire     [DatagramBurst][tunnelv1.MaxRelayUDPBytes]byte
	buffers  [DatagramBurst][]byte
	messages [DatagramBurst]ipv4.Message
}

// a single receiver owns the decrypted bytes through dispatch and consumption.
type DatagramBuffer struct {
	data [tunnelv1.MaxWholeRelayBytes]byte
}

var receivedDatagrams = sync.Pool{New: func() any { return new(DatagramBuffer) }}

func (b *DatagramBuffer) Release() {
	if b != nil {
		receivedDatagrams.Put(b)
	}
}

// OwnedDatagram holds one decrypted record until the final consumer releases
// Buffer. borrowed transports can transfer a standalone slice with nil Buffer.
type OwnedDatagram struct {
	Data   []byte
	Buffer *DatagramBuffer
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
	// at most sixteen physical bursts can wait for this session's reader.
	// dispatch drops further records without stalling another session.
	p := &relayUDP{conn: conn, ip: addr.AddrPort().Addr().Unmap(), reader: reader, writer: writer,
		socket: s, in: NewDatagramQueue[OwnedDatagram](16 * DatagramBurst), writing: make(chan struct{}, 1), released: make(chan struct{})}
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
		p.in.Discard(func(d OwnedDatagram) { d.Buffer.Release() })
		close(p.released)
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
		if record, valid := p.open(wire); valid {
			p.publish([]OwnedDatagram{record})
		}
	}
	s.mu.RUnlock()
	return true
}

// DispatchReady consumes only the consecutive protected records for one
// session. QUIC, STUN, and other sessions keep their original socket order.
// the caller retains the physical buffers and can reuse them on return.
func (s *RelaySocket) DispatchReady(messages []ipv4.Message) int {
	first := &messages[0]
	id, ok := tunnelv1.RelayUDPHandle(first.Buffers[0][:first.N])
	if !ok {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.sessions[id]
	if p == nil || p.conn.Context().Err() != nil {
		return 1
	}
	var records [DatagramBurst]OwnedDatagram
	n, consumed := 0, 0
	for i := range min(len(messages), len(records)) {
		m := &messages[i]
		wire := m.Buffers[0][:m.N]
		if i != 0 {
			if next, valid := tunnelv1.RelayUDPHandle(wire); !valid || next != id {
				break
			}
		}
		consumed++
		// never learn a destination from this packet. only the authenticated
		// management connection can validate a same-IP port change.
		addr, ok := m.Addr.(*net.UDPAddr)
		if m.Flags&udpTruncated != 0 || !ok || addr == nil || addr.Zone != "" || addr.Port < 1 || addr.Port > 65535 || addr.AddrPort().Addr().Unmap() != p.ip {
			continue
		}
		if record, valid := p.open(wire); valid {
			records[n] = record
			n++
		}
	}
	if n > 0 {
		p.publish(records[:n])
	}
	return consumed
}

func (p *relayUDP) open(wire []byte) (OwnedDatagram, bool) {
	buf := receivedDatagrams.Get().(*DatagramBuffer)
	payload, err := p.reader.OpenTo(buf.data[:0], wire)
	if err != nil {
		buf.Release()
		return OwnedDatagram{}, false
	}
	return OwnedDatagram{Data: payload[:len(payload):len(payload)], Buffer: buf}, true
}

func (p *relayUDP) publish(records []OwnedDatagram) {
	// consume the record number even on overflow. a later copy must not
	// become deliverable when the reader catches up.
	n, _ := p.in.Push(records)
	if n != len(records) {
		p.socket.drops.Add(uint64(len(records) - n))
		for _, d := range records[n:] {
			d.Buffer.Release()
		}
	}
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

// ErrDatagramRefused drops the unsent suffix without retiring a shared socket.
var ErrDatagramRefused = errors.New("muxsession: UDP admission expired")

func relayWriteError(err error) error {
	if failure.OnlyAny(err, syscall.EAGAIN, syscall.ENOBUFS) {
		return ErrDatagramCongestion
	}
	if failure.Only(err, syscall.EMSGSIZE) {
		return &quic.DatagramTooLargeError{}
	}
	return err
}

func (p *relayUDP) sendBatch(ctx context.Context, payloads [][]byte, check DatagramCheck) (int, error) {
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
		end := len(payloads)
		if batch == nil {
			end = sent + 1
		}
		if check != nil && !check(sent, end) {
			return sent, ErrDatagramRefused
		}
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
