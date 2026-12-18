package muxsession

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

const defaultQUICKeepAlivePeriod = 30 * time.Second

const compatibleQUICPacketSize = 1200

// use the negotiated datagram capability bit for protected UDP on v2.
// the QUIC connection carries management streams, never peer datagrams.
type QUICConfig struct {
	Config *quic.Config
	// UDPNetwork selects udp (the default), udp4, or udp6 for listeners.
	UDPNetwork string
	// PinnedRemoteIPLimit isolates accepted QUIC connections by canonical source
	// IP before packet dispatch. a nonzero bound opts in; port rebinding remains
	// possible, but changing IP requires a new connection. role owners select a
	// bound consistent with their accepted connection capacity.
	PinnedRemoteIPLimit int
}

// QUICDialer borrows a role owner's shared UDP transport. the connector owns the
// returned connection, not the dialer or its underlying socket.
type QUICDialer interface {
	DialQUIC(context.Context, net.Addr, *tls.Config, *quic.Config) (*quic.Conn, error)
}

// QUICConnector establishes QUIC multiplexed sessions through a required borrowed
// dialer. it never opens a UDP socket or closes the owner's transport.
type QUICConnector struct {
	TLSConfig *tls.Config
	Config    QUICConfig
	Dialer    QUICDialer
}

func (c QUICConnector) Connect(ctx context.Context, endpoint Endpoint) (Session, error) {
	session, err := connectQUIC(ctx, endpoint, c.TLSConfig, c.Config, c.Dialer, ALPN)
	if err != nil {
		return nil, err
	}
	return session, nil
}

// OwnedQUICConnector gives each attempt its own UDP socket. a failed dial closes
// it before returning; a successful native session owns it until Close. callers
// that need a shared source socket use QUICConnector with a borrowed dialer.
type OwnedQUICConnector struct {
	TLSConfig *tls.Config
	Config    QUICConfig
}

// QUICTransportCloseError keeps failed-dial cleanup distinct from an ordinary
// dial failure, which a caller may recover from through another transport.
type QUICTransportCloseError struct{ Err error }

func (e *QUICTransportCloseError) Error() string {
	return "muxsession: close owned QUIC transport: " + e.Err.Error()
}
func (e *QUICTransportCloseError) Unwrap() error { return e.Err }

func (c OwnedQUICConnector) Connect(ctx context.Context, endpoint Endpoint) (Session, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, errors.Join(ctx.Err(), cause)
	}
	transport, err := ListenQUICTransport("udp", ":0")
	if err != nil {
		return nil, err
	}
	session, err := c.connect(ctx, endpoint, transport)
	if err != nil {
		return nil, err
	}
	return session, nil
}

// connect consumes the concrete transport, including when validation or dialing
// fails. keeping ownership on quicSession preserves every native capability.
func (c OwnedQUICConnector) connect(ctx context.Context, endpoint Endpoint, transport *QUICTransport) (*quicSession, error) {
	session, err := connectQUIC(ctx, endpoint, c.TLSConfig, c.Config, transport, ALPN)
	if err != nil {
		var cleanup error
		if closeErr := transport.Close(); closeErr != nil {
			cleanup = &QUICTransportCloseError{Err: closeErr}
		}
		return nil, errors.Join(err, ctx.Err(), context.Cause(ctx), cleanup)
	}
	session.owned = transport
	if cause := context.Cause(ctx); cause != nil {
		return nil, errors.Join(ctx.Err(), cause, session.Close())
	}
	return session, nil
}

func connectQUIC(ctx context.Context, endpoint Endpoint, roots *tls.Config, transport QUICConfig, dialer QUICDialer, alpn string) (*quicSession, error) {
	if dialer == nil {
		return nil, errors.New("muxsession: QUIC requires an owner-supplied dialer")
	}
	if endpoint.Address == "" || endpoint.ServerName == "" {
		return nil, errors.New("muxsession: QUIC endpoint requires address and server name")
	}
	tlsConfig, err := transportTLSConfigForALPN(roots, endpoint.ServerName, false, alpn)
	if err != nil {
		return nil, err
	}
	config := quicConnectorConfig(transport.Config)
	if config.KeepAlivePeriod == 0 {
		config.KeepAlivePeriod = defaultQUICKeepAlivePeriod
	}
	connection, err := dialSharedQUIC(ctx, dialer, endpoint.Address, tlsConfig, config, net.DefaultResolver.LookupNetIP)
	if err != nil {
		// RFC 9001: CRYPTO_ERROR + TLS no_application_protocol.
		var transportError *quic.TransportError
		if errors.As(err, &transportError) && transportError.ErrorCode == 0x100+120 {
			return nil, errors.Join(ErrIncompatibleTunnel, err)
		}
		return nil, fmt.Errorf("muxsession: dial QUIC: %w", err)
	}
	if err := requireTransportALPN(connection.ConnectionState().TLS, alpn); err != nil {
		_ = connection.CloseWithError(1, "unexpected publisher transport protocol")
		return nil, err
	}
	return relaySession(connection, false, func() *RelaySocket {
		if d, ok := dialer.(interface{ RelaySocket() *RelaySocket }); ok {
			return d.RelaySocket()
		}
		return nil
	})
}

func relaySession(connection *quic.Conn, server bool, socket func() *RelaySocket) (*quicSession, error) {
	supported := connection.ConnectionState().SupportsDatagrams
	if !supported.Local || !supported.Remote {
		return newQUICSession(connection), nil
	}
	owner := socket()
	if owner == nil {
		_ = connection.CloseWithError(1, "missing relay UDP socket")
		return nil, errors.New("muxsession: protected UDP requires a shared socket dispatcher")
	}
	packets, err := owner.attach(connection, server)
	if err != nil {
		_ = connection.CloseWithError(1, "relay UDP setup failed")
		return nil, err
	}
	session := newQUICSession(connection)
	session.relay = packets
	return session, nil
}

// QUICListener accepts QUIC multiplexed sessions.
type QUICListener struct {
	relay      relayPacketView
	listener   *quic.Listener
	transport  *quic.Transport
	packetConn net.PacketConn
	closeOnce  sync.Once
	closeErr   error
	alpn       string
	sources    *sourceQUICListener
	nonQUICMu  sync.Mutex
	nonQUIC    net.PacketConn
}

// ListenQUIC starts a QUIC listener. the returned listener never accepts 0-RTT.
func ListenQUIC(address string, tlsConfig *tls.Config, config QUICConfig) (*QUICListener, error) {
	return listenQUICWithALPN(address, tlsConfig, config, ALPN)
}

// ListenQUICPacket takes ownership of a reserved UDP socket, including on error.
// callers can retain the bound address through configuration and startup without
// releasing the port between discovery and serving.
func ListenQUICPacket(packet net.PacketConn, tlsConfig *tls.Config, config QUICConfig) (*QUICListener, error) {
	if packet == nil {
		return nil, errors.New("muxsession: QUIC listener requires a packet socket")
	}
	if config.PinnedRemoteIPLimit < 0 {
		_ = packet.Close()
		return nil, errors.New("muxsession: source-bound QUIC requires a positive source limit")
	}
	serverConfig, err := transportTLSConfigForALPN(tlsConfig, "", true, ALPN)
	if err != nil {
		_ = packet.Close()
		return nil, err
	}
	if config.PinnedRemoteIPLimit > 0 {
		return listenSourceQUIC(packet, serverConfig, config, ALPN)
	}
	transport := &quic.Transport{Conn: packet}
	listener, err := transport.Listen(serverConfig, quicConfig(config.Config))
	if err != nil {
		_ = transport.Close()
		_ = packet.Close()
		return nil, fmt.Errorf("muxsession: listen QUIC: %w", err)
	}
	return &QUICListener{listener: listener, transport: transport, packetConn: packet, alpn: ALPN}, nil
}

func listenQUICWithALPN(address string, tlsConfig *tls.Config, config QUICConfig, alpn string) (*QUICListener, error) {
	if config.PinnedRemoteIPLimit < 0 {
		return nil, errors.New("muxsession: source-bound QUIC requires a positive source limit")
	}
	serverConfig, err := transportTLSConfigForALPN(tlsConfig, "", true, alpn)
	if err != nil {
		return nil, err
	}
	network := config.UDPNetwork
	if network == "" {
		network = "udp"
	}
	udpAddress, err := net.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, fmt.Errorf("muxsession: resolve QUIC listen address: %w", err)
	}
	packetConn, err := net.ListenUDP(network, udpAddress)
	if err != nil {
		return nil, fmt.Errorf("muxsession: listen QUIC UDP: %w", err)
	}
	if config.PinnedRemoteIPLimit > 0 {
		return listenSourceQUIC(packetConn, serverConfig, config, alpn)
	}
	transport := &quic.Transport{Conn: packetConn}
	listener, err := transport.Listen(serverConfig, quicConfig(config.Config))
	if err != nil {
		_ = transport.Close()
		_ = packetConn.Close()
		return nil, fmt.Errorf("muxsession: listen QUIC: %w", err)
	}
	return &QUICListener{listener: listener, transport: transport, packetConn: packetConn, alpn: alpn}, nil
}

func quicConnectorConfig(config *quic.Config) *quic.Config {
	config = quicConfig(config)
	if config.InitialPacketSize == 0 {
		config.InitialPacketSize = compatibleQUICPacketSize
	}
	return config
}

func (l *QUICListener) Accept(ctx context.Context) (Session, error) {
	var connection *quic.Conn
	var err error
	if l.sources != nil {
		connection, err = l.sources.accept(ctx)
	} else {
		connection, err = l.listener.Accept(ctx)
	}
	if err != nil {
		return nil, normalizeQUICError(err)
	}
	alpn := l.alpn
	if alpn == "" {
		alpn = ALPN
	}
	if err := requireTransportALPN(connection.ConnectionState().TLS, alpn); err != nil {
		_ = connection.CloseWithError(1, "unexpected publisher transport protocol")
		return nil, err
	}
	session, err := relaySession(connection, true, func() *RelaySocket {
		if l.sources != nil {
			return l.sources.relay
		}
		return l.relay.start(l.transport)
	})
	if err != nil {
		return nil, err
	}
	session.remoteIPBound = l.sources != nil
	return session, nil
}

func (l *QUICListener) Addr() net.Addr {
	if l.sources != nil {
		return l.packetConn.LocalAddr()
	}
	return l.listener.Addr()
}

// StopAccepting leaves accepted connections alive while the relay drains them.
func (l *QUICListener) StopAccepting() error {
	if l.sources != nil {
		return l.sources.stopAccepting()
	}
	return normalizeQUICError(l.listener.Close())
}

// Close completes ownership of the transport and socket after draining. closing
// only quic.Listener leaves accepted connections and connection-ID retirement
// timers alive, so the same UDP address may not be immediately reusable.
func (l *QUICListener) Close() error {
	l.closeOnce.Do(func() {
		l.nonQUICMu.Lock()
		if l.nonQUIC != nil {
			_ = l.nonQUIC.Close()
		}
		l.nonQUICMu.Unlock()
		if l.sources != nil {
			l.closeErr = l.sources.close()
			return
		}
		l.closeErr = errors.Join(l.StopAccepting(), normalizeQUICError(l.transport.Close()), l.packetConn.Close())
		l.relay.join()
	})
	return l.closeErr
}

func quicConfig(config *quic.Config) *quic.Config {
	if config == nil {
		config = new(quic.Config)
	} else {
		config = config.Clone()
	}
	config.Allow0RTT = false
	if config.MaxIncomingStreams == 0 {
		config.MaxIncomingStreams = defaultMaxIncomingStreams
	}
	if config.MaxIncomingUniStreams == 0 {
		config.MaxIncomingUniStreams = -1
	}
	return config
}

type quicSession struct {
	rtt           rttObservation
	rttDone       <-chan struct{}
	connection    *quic.Conn
	owned         *QUICTransport
	closeOnce     sync.Once
	closeErr      error
	packetOnce    sync.Once
	packets       *quicDatagramSender
	relay         *relayUDP
	remoteIPBound bool
}

func newQUICSession(connection *quic.Conn) *quicSession {
	session := &quicSession{connection: connection}
	// establish the actual estimator baseline before tunnel authentication.
	// QUIC's initial estimate can be nonzero without a measured sample.
	_ = session.RTT()
	session.rttDone = session.rtt.watch(session.Done(), session.rttEstimate)
	return session
}

// AdoptQUIC owns an established QUIC connection without taking ownership of
// its shared UDP socket. the dialing/listening owner supplies transport trust.
func AdoptQUIC(connection *quic.Conn) (MeasuredSession, error) {
	return AdoptQUICProtocol(connection, ALPN)
}

// AdoptQUICProtocol requires the role's explicitly negotiated inner protocol.
// it retains the same stream, RTT, and joined-close owner as ordinary adoption.
func AdoptQUICProtocol(connection *quic.Conn, protocol string) (MeasuredSession, error) {
	if connection == nil {
		return nil, errors.New("muxsession: established QUIC connection is required")
	}
	if err := requireTransportALPN(connection.ConnectionState().TLS, protocol); err != nil {
		_ = connection.CloseWithError(1, "unexpected peer transport protocol")
		return nil, err
	}
	return newQUICSession(connection), nil
}

// DatagramSession is an opted-in QUIC session's bounded packet delivery
// boundary. the caller must own datagram reception exclusively; stream
// acceptance and the session lifetime remain with the role owner.
type DatagramSession interface {
	// SendDatagram borrows the bytes until return. cancellation releases the
	// caller, not the borrowed session; a submitted packet may already be in flight.
	SendDatagram(context.Context, []byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	SupportsDatagrams() bool
}

var (
	_ Session         = (*quicSession)(nil)
	_ DatagramSession = (*quicSession)(nil)
)

func (s *quicSession) SendDatagram(ctx context.Context, b []byte) error {
	s.packetOnce.Do(func() {
		if s.relay != nil {
			s.packets = newQUICDatagramSender(s.connection.Context(), func(call context.Context, b []byte) error {
				_, err := s.SendDatagrams(call, [][]byte{b})
				return err
			})
		}
	})
	if s.packets == nil {
		return ErrClosed
	}
	return s.packets.send(ctx, b)
}

// the shared scheduler already owns a writer and the borrowed buffers. keep
// that ownership until the socket returns the exact accepted prefix, even if
// the registration retires during the write. never queue another worker hop.
func (s *quicSession) SendDatagrams(ctx context.Context, packets [][]byte) (int, error) {
	if s.relay == nil {
		return 0, ErrClosed
	}
	if len(packets) == 0 || len(packets) > DatagramBurst {
		return 0, tunnelv1.ErrRelayRecord
	}
	p := s.relay
	select {
	case p.writing <- struct{}{}:
		defer func() { <-p.writing }()
	case <-ctx.Done():
		return 0, context.Cause(ctx)
	case <-s.Done():
		return 0, s.Err()
	}
	if err := context.Cause(ctx); err != nil {
		return 0, err
	}
	if p.socket.batch != nil {
		return p.sendBatch(ctx, packets)
	}
	for i, b := range packets {
		if err := context.Cause(ctx); err != nil {
			return i, err
		}
		if accepted, err := p.send(ctx, b); err != nil {
			if accepted {
				i++
			}
			return i, err
		}
	}
	return len(packets), nil
}

func (s *quicSession) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	b, _, err := s.ReceiveOwnedDatagram(ctx)
	return b, err
}

func (s *quicSession) ReceiveOwnedDatagram(ctx context.Context) ([]byte, *DatagramBuffer, error) {
	if s.relay == nil {
		return nil, nil, ErrClosed
	}
	select {
	case <-ctx.Done():
		return nil, nil, context.Cause(ctx)
	case <-s.Done():
		return nil, nil, s.Err()
	case b := <-s.relay.in:
		if err := s.Err(); err != nil {
			b.Release()
			return nil, nil, err
		}
		return b.data[:b.n:b.n], b, nil
	}
}
func (s *quicSession) SupportsDatagrams() bool {
	return s.relay != nil
}

func (s *quicSession) LocalAddr() net.Addr  { return s.connection.LocalAddr() }
func (s *quicSession) RemoteAddr() net.Addr { return s.connection.RemoteAddr() }
func (s *quicSession) RemoteIPBound() bool  { return s.remoteIPBound }
func (s *quicSession) TLSConnectionState() tls.ConnectionState {
	return s.connection.ConnectionState().TLS
}

func (s *quicSession) OpenStream(ctx context.Context) (Stream, error) {
	stream, err := s.connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, normalizeQUICError(err)
	}
	return &quicStream{
		Stream:      stream,
		sessionDone: s.Done(),
		local:       s.connection.LocalAddr(),
		remote:      s.connection.RemoteAddr(),
	}, nil
}

func (s *quicSession) AcceptStream(ctx context.Context) (Stream, error) {
	stream, err := s.connection.AcceptStream(ctx)
	if err != nil {
		return nil, normalizeQUICError(err)
	}
	return &quicStream{
		Stream:      stream,
		sessionDone: s.Done(),
		local:       s.connection.LocalAddr(),
		remote:      s.connection.RemoteAddr(),
	}, nil
}

func (s *quicSession) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = normalizeQUICError(s.connection.CloseWithError(0, ""))
		<-s.rttDone
		if s.relay != nil {
			<-s.relay.released
			s.relay.writing <- struct{}{}
			<-s.relay.writing
		}
		// seal lazy startup too, including concurrent sends after session closure.
		s.packetOnce.Do(func() {})
		if s.packets != nil {
			<-s.packets.done
		}
		if s.owned != nil {
			if err := s.owned.Close(); err != nil {
				s.closeErr = errors.Join(s.closeErr, &QUICTransportCloseError{Err: err})
			}
		}
	})
	return s.closeErr
}

func (s *quicSession) Done() <-chan struct{} { return s.connection.Context().Done() }

func (s *quicSession) Err() error {
	select {
	case <-s.Done():
		return normalizeQUICError(context.Cause(s.connection.Context()))
	default:
		return nil
	}
}

func normalizeQUICError(err error) error {
	if err == nil {
		return nil
	}
	var applicationError *quic.ApplicationError
	if errors.As(err, &applicationError) && applicationError.ErrorCode == 0 {
		return errors.Join(ErrClosed, err)
	}
	// quic also wraps net.ErrClosed for failed closes and timeouts. retain
	// those typed failures rather than treating them as a normal shutdown.
	if err == net.ErrClosed {
		return ErrClosed
	}
	return err
}

type quicStream struct {
	*quic.Stream
	sessionDone <-chan struct{}
	local       net.Addr
	remote      net.Addr
}

func (s *quicStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	return n, normalizeQUICStreamError(s.sessionDone, err)
}

func (s *quicStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	return n, normalizeQUICStreamError(s.sessionDone, err)
}

func normalizeQUICStreamError(sessionDone <-chan struct{}, err error) error {
	application, isApplication := err.(*quic.ApplicationError)
	_, idle := err.(*quic.IdleTimeoutError)
	if idle || isApplication && application.ErrorCode == 0 {
		// quic-go wakes stream i/o before canceling the connection context.
		// publish the already-decided session end before a lifetime writer
		// classifies its result. stream resets and i/o deadlines never wait.
		<-sessionDone
	}
	return normalizeQUICError(err)
}

func (s *quicStream) Close() error {
	s.Stream.CancelRead(0)
	err := s.Stream.Close()
	if err != nil {
		// quic's Close returns an untyped error after a send reset. our own
		// reset, or a peer's normal stop, already released that direction.
		// retain an abnormal peer reset as its typed cause, not the generic
		// "close called for canceled stream" cleanup error.
		var reset *quic.StreamError
		if cause := context.Cause(s.Stream.Context()); errors.As(cause, &reset) {
			if !reset.Remote || reset.ErrorCode == 0 {
				return nil
			}
			return cause
		}
	}
	return err
}

func (s *quicStream) CloseWrite() error {
	err := s.Stream.Close()
	if err == nil {
		return nil
	}
	// quic-go only fails send close for a reset, and records its cause under
	// the same lock. reading before Close can miss a concurrent visitor reset.
	// keep a successful FIN even if the send context is canceled afterward.
	reset, ok := context.Cause(s.Stream.Context()).(*quic.StreamError)
	if !ok || reset.StreamID != s.Stream.StreamID() {
		return err
	}
	if reset.Remote && reset.ErrorCode == 0 {
		return nil
	}
	return reset
}

func (s *quicStream) Reset(code uint32) error {
	errorCode := quic.StreamErrorCode(code)
	s.Stream.CancelRead(errorCode)
	s.Stream.CancelWrite(errorCode)
	return nil
}

func (s *quicStream) LocalAddr() net.Addr { return s.local }

func (s *quicStream) RemoteAddr() net.Addr { return s.remote }
