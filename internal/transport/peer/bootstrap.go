package peer

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"

	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

// BootstrapCarrier authenticates a publisher before exchanging a role-owned
// binding. successful packet delivery borrows the caller's carrier lifetime, not
// this setup context. the callback must not start a concurrent reader.
func BootstrapCarrier(ctx context.Context, outer net.Conn, trust *tls.Config, server bool, exchange func(io.ReadWriter) error) (result net.Conn, err error) {
	until, ok := ctx.Deadline()
	if !ok || outer == nil || trust == nil || exchange == nil || !server && (trust.ServerName == "" || trust.InsecureSkipVerify) {
		return nil, ErrConfiguration
	}
	if err = outer.SetDeadline(until); err != nil {
		return nil, err
	}
	joined := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(joined); _ = outer.SetDeadline(time.Now()) })
	defer func() {
		if !stop() {
			<-joined
		}
		err = errors.Join(err, context.Cause(ctx))
		if err == nil {
			err = outer.SetDeadline(time.Time{})
		}
		if err != nil {
			result = nil
		}
	}()
	trust = tlspolicy.RequirePostQuantum(trust)
	trust.NextProtos = []string{tunnelv1.ServicePeerALPN}
	var secured *tls.Conn
	if server {
		secured = tls.Server(outer, trust)
	} else {
		secured = tls.Client(outer, trust)
	}
	if err = secured.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if secured.ConnectionState().NegotiatedProtocol != tunnelv1.ServicePeerALPN {
		return nil, ErrConfiguration
	}
	if err = exchange(secured); err != nil {
		return nil, err
	}
	return &bootstrapCarrierConn{Conn: secured, outer: outer, publisher: server}, nil
}

type bootstrapCarrierConn struct {
	net.Conn
	outer     net.Conn
	publisher bool
}

func (c *bootstrapCarrierConn) Close() error {
	return c.closeLifetime(nil, nil)
}

func (c *bootstrapCarrierConn) closeLifetime(readDone <-chan struct{}, session muxsession.Session) error {
	// the publisher's reply stream must send ReturnEnded. a bare FIN is a
	// truncated reply at the relay, even after a successful bootstrap.
	// ingress sends its FIN first and lets the existing lifetime reader
	// consume ReturnEnded before Close cancels reads on the shared transport.
	if stream, ok := c.outer.(interface{ CloseWrite() error }); ok && (c.publisher || readDone != nil) {
		until := time.Now().Add(time.Second)
		err := c.outer.SetWriteDeadline(until)
		if err == nil {
			err = stream.CloseWrite()
		}
		if !c.publisher && err == nil {
			timer := time.NewTimer(time.Until(until))
			select {
			case <-readDone:
			case <-timer.C:
			}
			timer.Stop()
		}
		// a lost relay can reset both the ReturnEnded write and the FIN.
		// only attribute those exact errors to the terminated relay session.
		// the physical close still joins and reports its own failures.
		if carrierClosePropagation(err) || muxsession.NormalSessionCloseOnly(err) ||
			session != nil && muxsession.SessionCloseCauseOnly(session, err) {
			err = nil
		}
		return errors.Join(err, c.outer.Close())
	}
	return c.outer.Close()
}

// reserve room for peer control even when every visitor requests capacity.
func ServiceControlLimit(visitors int) int { return visitors + 3 }

// ServiceSessionConfig uses the public visitor's existing 64 KiB receive window
// for each data/completion stream. aggregate credit follows the explicit run
// allowance, including control, rather than a per-visitor peer ceiling.
func ServiceSessionConfig(visitors int, client bool) (*quic.Config, error) {
	if visitors < 1 || visitors > 1<<21 {
		return nil, ErrConfiguration
	}
	config, err := (muxsession.QUICResources{Streams: 2 * visitors, ControlStreams: 1, ControlUniStreams: 2, ReceiveBytes: (int64(2*visitors) + 3) * (128 << 10)}).QUICConfig()
	if err != nil {
		return nil, err
	}
	config.HandshakeIdleTimeout = 5 * time.Second
	config.MaxIdleTimeout = 45 * time.Second
	config.KeepAlivePeriod = peerKeepAlivePeriod
	if client {
		config.MaxIncomingStreams = -1
	}
	return config, nil
}
