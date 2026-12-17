package peer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

const peerKeepAlivePeriod = 10 * time.Second

// SessionTransport owns inner QUIC setup on one peer endpoint. it borrows the
// endpoint: the role owner closes packet delivery after finishing its streams and
// connectivity workers. setup cancellation never becomes the session lifetime.
type SessionTransport struct {
	packets      *Endpoint
	transport    *quic.Transport
	remote       net.Addr
	observations bool
}

func NewSessionTransport(packets *Endpoint) *SessionTransport {
	return NewSocketSessionTransport(packets, nil)
}

// NewSocketSessionTransport lets inner QUIC use the shared socket's packet
// batching capabilities. the endpoint still owns all reads and writes.
func NewSocketSessionTransport(packets *Endpoint, socket *Socket) *SessionTransport {
	t := &SessionTransport{packets: packets, transport: &quic.Transport{Conn: packets}}
	if packets != nil {
		t.remote = packets.RemoteAddr()
		t.configurePacketHandoff()
		if socket != nil && !t.endpointPacketIO() {
			t.useSocket(socket)
		} else {
			t.configureVirtualBatch()
			t.configurePacketWriter()
		}
	}
	return t
}

// EnableConnectorObservations opts into diagnostics without changing the
// original inner-session protocol offered to older endpoints. call before setup.
func (t *SessionTransport) EnableConnectorObservations() { t.observations = true }

func (t *SessionTransport) sessionTLS(trust *tls.Config) (*tls.Config, error) {
	config, err := sessionTLS(trust)
	if err == nil && t.observations {
		config.NextProtos = []string{tunnelv1.ConnectorObservationALPN, muxsession.ALPN}
	}
	return config, err
}

func sessionTLS(trust *tls.Config) (*tls.Config, error) {
	if trust == nil {
		return nil, ErrConfiguration
	}
	config := tlspolicy.RequirePostQuantum(trust)
	config.NextProtos = []string{muxsession.ALPN}
	return config, nil
}

// Dial authenticates the publisher and adopts the connection's shared stream and
// RTT implementation. raw QUIC is returned only for the connectivity exchange.
func (t *SessionTransport) Dial(ctx context.Context, trust *tls.Config, config *quic.Config) (muxsession.MeasuredSession, *quic.Conn, error) {
	if t.packets == nil || config == nil || trust == nil || trust.ServerName == "" || trust.InsecureSkipVerify {
		return nil, nil, ErrConfiguration
	}
	trust, err := t.sessionTLS(trust)
	if err != nil {
		return nil, nil, err
	}
	connection, err := t.transport.Dial(ctx, t.remote, trust, t.packets.sessionQUICConfig(config))
	if err != nil {
		return nil, nil, err
	}
	return adoptSession(ctx, connection, t.observations, t.packets.RemoteAddr())
}

// SessionListener accepts a peer connection. closing the listener
// stops acceptance, not an accepted session or its packet carriers.
type SessionListener struct {
	listener     *quic.Listener
	remote       net.Addr
	observations bool
}

func (t *SessionTransport) Listen(trust *tls.Config, config *quic.Config) (*SessionListener, error) {
	if t.packets == nil || config == nil {
		return nil, ErrConfiguration
	}
	trust, err := t.sessionTLS(trust)
	if err != nil {
		return nil, err
	}
	listener, err := t.transport.Listen(trust, t.packets.sessionQUICConfig(config))
	if err != nil {
		return nil, err
	}
	return &SessionListener{listener: listener, remote: t.packets.RemoteAddr(), observations: t.observations}, nil
}

func (l *SessionListener) Accept(ctx context.Context) (muxsession.MeasuredSession, *quic.Conn, error) {
	connection, err := l.listener.Accept(ctx)
	if err != nil {
		return nil, nil, err
	}
	return adoptSession(ctx, connection, l.observations, l.remote)
}

func adoptSession(ctx context.Context, connection *quic.Conn, observations bool, remote net.Addr) (muxsession.MeasuredSession, *quic.Conn, error) {
	protocol := muxsession.ALPN
	if observations && connection.ConnectionState().TLS.NegotiatedProtocol == tunnelv1.ConnectorObservationALPN {
		protocol = tunnelv1.ConnectorObservationALPN
	}
	session, err := muxsession.AdoptQUICProtocol(connection, protocol, remote)
	if err != nil {
		return nil, nil, errors.Join(err, connection.CloseWithError(1, "peer session rejected"))
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, errors.Join(cause, session.Close())
	}
	return session, connection, nil
}

func (e *Endpoint) sessionQUICConfig(config *quic.Config) *quic.Config {
	config = config.Clone()
	e.sizing.configure(config)
	config.Allow0RTT = false
	config.InitialPacketSize = tunnelv1.MaxPeerPacketBytes
	config.DisablePathMTUDiscovery = true
	// packet-path probes prove delivery, not inner QUIC activity. keep a
	// healthy idle session alive without changing its loss or authority fence.
	if config.KeepAlivePeriod == 0 {
		config.KeepAlivePeriod = peerKeepAlivePeriod
	}
	return config
}

func (l *SessionListener) Close() error  { return l.listener.Close() }
func (t *SessionTransport) Close() error { return t.transport.Close() }

// CloseIdleSession is for the last session on a retiring endpoint. the owner
// has stopped admissions but keeps packet delivery alive through the close.
func (t *SessionTransport) CloseIdleSession(session muxsession.Session, until time.Time) error {
	t.packets.mu.Lock()
	t.packets.drainUntil = until
	if p := t.packets.paths[t.packets.active]; p != nil {
		p.queue.notifySpace()
	}
	t.packets.mu.Unlock()
	return session.Close()
}
