package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

const (
	sourceQUICPendingLimit = 64
	sourceQUICQueue        = 16
	sourceQUICQueueBytes   = 8 << 20
	sourceQUICPacketBytes  = 64 << 10
	sourceQUICOOBBytes     = 128
)

// sourceQUICListener dispatches protected UDP before management QUIC. ingress
// shares one bounded virtual socket. pinned listeners instead use one socket
// per canonical source IP. each socket has a separate QUIC connection-ID table,
// so a packet from another IP cannot reach an established connection, even with
// a current connection ID and valid encryption. quic-go dispatches frames before
// updating RemoteAddr; checking that address after dispatch is not an IP fence.
//
// these are transport lifetimes, not publisher or connector authority. the role
// owner still authenticates every accepted connection and chooses when to drain.
// metadata-capable virtual sockets provide their own batch reader so QUIC never
// reads the physical socket directly and bypasses this source demultiplexer.
type sourceQUICListener struct {
	relay                *RelaySocket
	packet               net.PacketConn
	oob                  quic.OOBCapablePacketConn
	trust                *tls.Config
	config               *quic.Config
	limit                int
	ctx                  context.Context
	cancel               context.CancelFunc
	mu                   sync.Mutex
	shared               *sourceQUICSocket
	sources              map[netip.Addr]*sourceQUICSocket
	pending, queuedBytes int
	stopped              bool
	stop                 chan struct{}
	accepted             chan *quic.Conn
	wait                 sync.WaitGroup
	once                 sync.Once
	err                  error
	nonQUIC              *nonQUICPacketConn
	nonQUICQueue         chan sourceQUICPacket
}

type sourceQUICPacket struct {
	data    []byte
	oob     []byte
	flags   int
	address *net.UDPAddr
	storage *sourceQUICBuffer
}

func (p sourceQUICPacket) size() int { return len(p.data) + len(p.oob) }

// pool only full-size packets. small packets and larger receives keep their
// exact-size allocations so short inputs cannot pin a large receive buffer.
type sourceQUICBuffer [1500 + sourceQUICOOBBytes]byte

var sourceQUICBuffers = sync.Pool{New: func() any { return new(sourceQUICBuffer) }}

func (p *sourceQUICPacket) store(data, oob []byte) {
	if len(data) >= 1024 && len(data)+len(oob) <= len(sourceQUICBuffer{}) {
		p.storage = sourceQUICBuffers.Get().(*sourceQUICBuffer)
		p.data = p.storage[:0:len(data)]
		p.oob = p.storage[len(data):len(data)]
	}
	p.data = append(p.data, data...)
	p.oob = append(p.oob, oob...)
}

func (p sourceQUICPacket) release() {
	if p.storage != nil {
		sourceQUICBuffers.Put(p.storage)
	}
}

type sourceQUICSocket struct {
	owner           *sourceQUICListener
	ip              netip.Addr
	ctx             context.Context
	cancel          context.CancelFunc
	packets         chan sourceQUICPacket
	listener        *quic.Listener
	transport       *quic.Transport
	created, idleAt time.Time
	active          int
	pending         bool
	once            sync.Once
	deadlineMu      sync.Mutex
	readDeadline    time.Time
	readChanged     chan struct{}
}

func listenSourceQUIC(packet net.PacketConn, trust *tls.Config, config QUICConfig, alpn string) (*QUICListener, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sourceQUICListener{packet: packet, trust: trust, config: quicConfig(config.Config), limit: config.PinnedRemoteIPLimit,
		ctx: ctx, cancel: cancel, stop: make(chan struct{})}
	s.relay = NewRelaySocket(packet, packet.WriteTo)
	s.oob, _ = packet.(quic.OOBCapablePacketConn)
	// validate the configuration before starting the physical reader. pinned
	// listeners discard the probe; the shared listener keeps this transport.
	socket, err := s.listen(netip.Addr{})
	if err != nil {
		cancel()
		_ = packet.Close()
		return nil, fmt.Errorf("muxsession: listen QUIC: %w", err)
	}
	if s.limit == 0 {
		s.shared = socket
	} else {
		socket.close()
		s.sources = make(map[netip.Addr]*sourceQUICSocket)
		s.accepted = make(chan *quic.Conn, sourceQUICPendingLimit)
		s.wait.Go(s.expire)
	}
	s.wait.Go(s.receive)
	return &QUICListener{packetConn: packet, alpn: alpn, sources: s}, nil
}

func (s *sourceQUICListener) listen(ip netip.Addr) (*sourceQUICSocket, error) {
	ctx, cancel := context.WithCancel(s.ctx)
	p := &sourceQUICSocket{owner: s, ip: ip, ctx: ctx, cancel: cancel, packets: make(chan sourceQUICPacket, sourceQUICQueue),
		created: time.Now(), pending: ip.IsValid(), readChanged: make(chan struct{})}
	p.transport = &quic.Transport{Conn: p.packetConn()}
	var err error
	p.listener, err = p.transport.Listen(s.trust, s.config)
	if err != nil {
		cancel()
		_ = p.transport.Close()
		return nil, err
	}
	return p, nil
}

func (s *sourceQUICListener) receive() {
	defer s.cancel()
	// only batch the original descriptor. a packet wrapper may implement
	// admission or source translation in its single-packet read.
	if udp, ok := s.packet.(*net.UDPConn); ok && s.receiveBatch(udp) {
		return
	}
	buffer := make([]byte, sourceQUICPacketBytes)
	oob := make([]byte, sourceQUICOOBBytes)
	for {
		var n, oobn, flags int
		var address net.Addr
		var err error
		if s.oob != nil {
			n, oobn, flags, address, err = s.oob.ReadMsgUDP(buffer, oob)
		} else {
			n, address, err = s.packet.ReadFrom(buffer)
		}
		if err != nil {
			s.receiveError(err)
			return
		}
		s.dispatch(buffer[:n], oob[:oobn], flags, address)
	}
}

func (s *sourceQUICListener) receiveError(err error) {
	if s.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
	}
}

func (s *sourceQUICListener) receiveBatch(socket *net.UDPConn) bool {
	read := UDPBatchReader(socket)
	if read == nil {
		return false
	}
	var messages [DatagramBurst]ipv4.Message
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, sourceQUICPacketBytes)}
		messages[i].OOB = make([]byte, sourceQUICOOBBytes)
	}
	for {
		n, err := read(messages[:], 0)
		for i := 0; i < n; {
			if count := s.relay.DispatchReady(messages[i:n]); count != 0 {
				i += count
				continue
			}
			m := &messages[i]
			s.dispatch(m.Buffers[0][:m.N], m.OOB[:m.NN], m.Flags, m.Addr)
			i++
		}
		if err != nil {
			if errors.Is(err, errors.ErrUnsupported) {
				return false
			}
			s.receiveError(err)
			return true
		}
	}
}

func (s *sourceQUICListener) dispatch(buffer, oob []byte, flags int, address net.Addr) {
	udp, ok := address.(*net.UDPAddr)
	if !ok || udp == nil || udp.Zone != "" || udp.Port < 1 || udp.Port > 65535 || flags&udpTruncated != 0 {
		return
	}
	ip := udp.AddrPort().Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || s.relay.Dispatch(buffer, udp.AddrPort()) {
		return
	}
	n, oobn := len(buffer), len(oob)
	s.mu.Lock()
	// classify before source lookup/allocation: discovery must not allocate a
	// QUIC transport, consume the handshake budget, or reach a source's table.
	if n > 0 && buffer[0]&0x40 == 0 {
		if n <= sourceNonQUICPacketBytes && s.nonQUIC != nil && s.nonQUIC.ctx.Err() == nil && len(s.nonQUICQueue) < cap(s.nonQUICQueue) {
			s.nonQUICQueue <- sourceQUICPacket{data: append([]byte(nil), buffer[:n]...), oob: append([]byte(nil), oob[:oobn]...), address: net.UDPAddrFromAddrPort(udp.AddrPort())}
		}
		s.mu.Unlock()
		return
	}
	source := s.shared
	if source == nil {
		source = s.sources[ip]
	}
	if source == nil && !s.stopped && s.ctx.Err() == nil && len(s.sources) < s.limit && s.pending < sourceQUICPendingLimit && n >= 1200 && buffer[0]&0xc0 == 0xc0 {
		// only a possible long-header handshake allocates a transport. the
		// QUIC implementation, not this demultiplexer, validates its contents.
		source, _ = s.listen(ip)
		if source != nil {
			s.sources[ip] = source
			s.pending++
			s.wait.Go(source.accept)
		}
	}
	if source != nil && source.ctx.Err() == nil && len(source.packets) < sourceQUICQueue && s.queuedBytes+n+oobn <= sourceQUICQueueBytes {
		packet := sourceQUICPacket{address: net.UDPAddrFromAddrPort(udp.AddrPort()), flags: flags}
		packet.store(buffer[:n], oob[:oobn])
		source.packets <- packet
		s.queuedBytes += n + oobn
	}
	s.mu.Unlock()
}

func (p *sourceQUICSocket) accept() {
	s := p.owner
	for {
		connection, err := p.listener.Accept(s.ctx)
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.stopped || s.ctx.Err() != nil || s.sources[p.ip] != p {
			s.mu.Unlock()
			_ = connection.CloseWithError(0, "")
			continue
		}
		p.active++
		if p.pending {
			p.pending = false
			s.pending--
		}
		s.wait.Add(1)
		context.AfterFunc(connection.Context(), func() {
			defer s.wait.Done()
			s.mu.Lock()
			p.active--
			p.idleAt = time.Now()
			s.mu.Unlock()
		})
		queued := false
		select {
		case s.accepted <- connection:
			queued = true
		default:
		}
		s.mu.Unlock()
		if !queued {
			_ = connection.CloseWithError(0, "")
		}
	}
}

func (s *sourceQUICListener) accept(ctx context.Context) (*quic.Conn, error) {
	if s.shared != nil {
		// keep quic-go's own accept queue and connection lifetime. only
		// per-IP transports need fan-in and idle expiry.
		conn, err := s.shared.listener.Accept(ctx)
		if err != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.err != nil {
				return nil, s.err
			}
		}
		return conn, err
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-s.ctx.Done():
		s.mu.Lock()
		err := s.err
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, ErrClosed
	case <-s.stop:
		return nil, ErrClosed
	case connection := <-s.accepted:
		s.mu.Lock()
		stopped := s.stopped || s.ctx.Err() != nil || ctx.Err() != nil
		s.mu.Unlock()
		if stopped {
			_ = connection.CloseWithError(0, "")
			return nil, ErrClosed
		}
		return connection, nil
	}
}

func (s *sourceQUICListener) expire() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			var expired []*sourceQUICSocket
			s.mu.Lock()
			for ip, p := range s.sources {
				// failed handshakes spend a fixed budget; repeated spoofed packets
				// cannot keep a pending source alive. accepted connections own their
				// ordinary QUIC deadlines, then retain a short retirement interval.
				until := p.idleAt.Add(30 * time.Second)
				if p.pending {
					until = p.created.Add(10 * time.Second)
				}
				if p.active == 0 && !until.After(now) {
					delete(s.sources, ip)
					if p.pending {
						s.pending--
					}
					expired = append(expired, p)
				}
			}
			s.mu.Unlock()
			for _, p := range expired {
				p.close()
			}
		}
	}
}

func (s *sourceQUICListener) socketsLocked() []*sourceQUICSocket {
	if s.shared != nil {
		return []*sourceQUICSocket{s.shared}
	}
	sockets := make([]*sourceQUICSocket, 0, len(s.sources))
	for _, p := range s.sources {
		sockets = append(sockets, p)
	}
	return sockets
}

func (s *sourceQUICListener) stopAccepting() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	close(s.stop)
	sources := s.socketsLocked()
	var queued []*quic.Conn
	draining := true
	for draining {
		select {
		case connection := <-s.accepted:
			queued = append(queued, connection)
		default:
			draining = false
		}
	}
	s.mu.Unlock()
	for _, p := range sources {
		_ = p.listener.Close()
	}
	for _, connection := range queued {
		_ = connection.CloseWithError(0, "")
	}
	return nil
}

func (s *sourceQUICListener) close() error {
	s.once.Do(func() {
		_ = s.stopAccepting()
		s.cancel()
		closeErr := s.packet.Close()
		s.mu.Lock()
		sources := s.socketsLocked()
		s.mu.Unlock()
		for _, p := range sources {
			p.close()
		}
		s.wait.Wait()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.err = errors.Join(s.err, closeErr)
		s.sources = nil
		s.pending = 0
		// a borrowed discovery reader can still consume a queued packet after
		// cancellation. never block behind a competing receive during cleanup.
		for {
			select {
			case <-s.nonQUICQueue:
			default:
				return
			}
		}
	})
	return s.err
}

func (p *sourceQUICSocket) close() {
	p.once.Do(func() {
		p.cancel()
		_ = p.listener.Close()
		_ = p.transport.Close()
		p.owner.mu.Lock()
		for len(p.packets) > 0 {
			packet := <-p.packets
			p.owner.queuedBytes -= packet.size()
			packet.release()
		}
		p.owner.mu.Unlock()
	})
}

func (p *sourceQUICSocket) ReadFrom(buffer []byte) (int, net.Addr, error) {
	packet, err := p.readPacket()
	if err != nil {
		return 0, nil, err
	}
	n := copy(buffer, packet.data)
	packet.release()
	return n, packet.address, nil
}

func (p *sourceQUICSocket) readPacket() (sourceQUICPacket, error) {
	for {
		p.deadlineMu.Lock()
		until, changed := p.readDeadline, p.readChanged
		p.deadlineMu.Unlock()
		var expired <-chan time.Time
		var timer *time.Timer
		if !until.IsZero() {
			if !until.After(time.Now()) {
				return sourceQUICPacket{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(until))
			expired = timer.C
		}
		select {
		case <-p.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return sourceQUICPacket{}, net.ErrClosed
		case <-expired:
			return sourceQUICPacket{}, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case packet := <-p.packets:
			if timer != nil {
				timer.Stop()
			}
			p.owner.mu.Lock()
			p.owner.queuedBytes -= packet.size()
			p.owner.mu.Unlock()
			if p.ctx.Err() != nil {
				packet.release()
				return sourceQUICPacket{}, net.ErrClosed
			}
			return packet, nil
		}
	}
}

func (p *sourceQUICSocket) WriteTo(buffer []byte, address net.Addr) (int, error) {
	if err := p.checkDestination(address); err != nil {
		return 0, err
	}
	return p.owner.packet.WriteTo(buffer, address)
}

func (p *sourceQUICSocket) checkDestination(address net.Addr) error {
	udp, ok := address.(*net.UDPAddr)
	if !ok || udp == nil || udp.Zone != "" || udp.Port < 1 || udp.Port > 65535 ||
		!udp.AddrPort().Addr().IsValid() || udp.IP.IsUnspecified() ||
		p.owner.limit > 0 && udp.AddrPort().Addr().Unmap() != p.ip {
		return errors.New("muxsession: QUIC destination changed its bound source IP")
	}
	if p.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
}

func (p *sourceQUICSocket) Close() error        { p.cancel(); return nil }
func (p *sourceQUICSocket) LocalAddr() net.Addr { return p.owner.packet.LocalAddr() }
func (p *sourceQUICSocket) SetReadBuffer(size int) error {
	if socket, ok := p.owner.packet.(interface{ SetReadBuffer(int) error }); ok {
		return socket.SetReadBuffer(size)
	}
	return errors.ErrUnsupported
}
func (p *sourceQUICSocket) SetWriteBuffer(size int) error {
	if socket, ok := p.owner.packet.(interface{ SetWriteBuffer(int) error }); ok {
		return socket.SetWriteBuffer(size)
	}
	return errors.ErrUnsupported
}
func (p *sourceQUICSocket) SetReadDeadline(until time.Time) error {
	p.deadlineMu.Lock()
	defer p.deadlineMu.Unlock()
	p.readDeadline = until
	close(p.readChanged)
	p.readChanged = make(chan struct{})
	return nil
}
func (p *sourceQUICSocket) SetWriteDeadline(until time.Time) error {
	// quic-go owns packet write scheduling and never sets a UDP write deadline.
	// changing the shared socket's deadline here would interrupt other sources.
	if !until.IsZero() {
		return errors.ErrUnsupported
	}
	return nil
}
func (p *sourceQUICSocket) SetDeadline(until time.Time) error {
	return errors.Join(p.SetReadDeadline(until), p.SetWriteDeadline(until))
}
