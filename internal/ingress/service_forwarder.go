package ingress

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// OpenService uses the exact-process relay pool for public service streams.
// it sends no PROXY or visitor bytes itself.
func (f *Forwarder) OpenService(ctx context.Context, relay ingressv1.ServiceRelay, header tunnelv1.ServiceForwardingHeader, reserve func(context.Context) error) (result net.Conn, retErr error) {
	if header.Peer != nil && f != nil && f.peerTLS != nil && f.peerState != nil {
		return f.openSharedServicePeer(ctx, relay, header, reserve)
	}
	header.Peer = nil
	connection, err := f.openServiceRelay(ctx, relay, header, reserve)
	if err != nil {
		return nil, err
	}
	return connection, nil
}

func (f *Forwarder) openServiceRelay(ctx context.Context, relay ingressv1.ServiceRelay, header tunnelv1.ServiceForwardingHeader, reserve func(context.Context) error) (result *serviceForwardingConn, retErr error) {
	operation := observability.OpIngressForwardingAck
	var finish func(error)
	peerOpening := header.Kind == tunnelv1.ServicePeerCarrierStream && header.Peer != nil && header.Peer.Mode == tunnelv1.ServicePeerCarrier
	command := header.Kind == tunnelv1.ServicePeerCarrierStream && !peerOpening
	if peerOpening {
		operation = observability.OpIngressOpenPeerConnection
		ctx, finish = observability.Start(ctx, "ingress.peer_connection")
	} else if command {
		operation = observability.OpIngressPeerCommand
		ctx, finish = observability.Start(ctx, "ingress.peer_command")
	} else {
		ctx, finish = observability.Start(ctx, "ingress.private_relay_attempt")
	}
	defer func() { finish(retErr) }()
	if f == nil || f.connector == nil || header.Validate() != nil || relay.TlsServerName == "" || relay.InternalRelayAddress == "" ||
		relay.ConnectionSlot < 0 || relay.ConnectionSlot > 1 || relay.ConnectionAssignmentRevision < 1 || relay.RelayLeaseRevision < 1 ||
		tunnel.ServiceForwardingRef(header) != privateRelayRef(header, relay) ||
		header.RelayID != relay.RelayId || header.RelayRunID != relay.RelayRunId || header.RelayLeaseRevision != uint64(relay.RelayLeaseRevision) ||
		!relay.ServingUntil.After(time.Now()) || !header.ExpiresAt.After(time.Now()) {
		return nil, ErrServiceAdmission
	}
	target := relayTarget{address: relay.InternalRelayAddress, serverName: relay.TlsServerName, relayServiceID: relay.RelayServiceId,
		relayID: relay.RelayId, relayRunID: relay.RelayRunId, relayLeaseRevision: uint64(relay.RelayLeaseRevision)}
	for attempt := 0; ; attempt++ {
		session, transport, reused, err := f.session(ctx, target)
		if err != nil {
			return nil, &tunnel.OpeningError{Step: "get_relay_session", Err: err}
		}
		started := time.Now()
		if !command {
			path := tunnelv1.ServiceNetworkPath{}
			if header.NetworkPath != nil {
				path = *header.NetworkPath
			}
			path.IngressRelayTransport = string(transport)
			sample := session.RTT()
			path.IngressRelayRTTMillis = float64(sample.Duration) / float64(time.Millisecond)
			path.IngressRelayRTTObservedAt = sample.ObservedAt
			header.NetworkPath = &path
		}
		unregister := func() {}
		if reserve != nil {
			unregister, err = session.RegisterServiceCapacity(f.context, header, reserve)
			if err != nil {
				return nil, &tunnel.OpeningError{Step: "register_capacity", Err: err}
			}
		}
		stream, acceptedPeer, err := session.OpenServiceForwardingDelivery(ctx, header)
		if err == nil && peerOpening != acceptedPeer {
			var cleanup error
			if closeErr := stream.Close(); closeErr != nil {
				cleanup = &tunnel.SessionCleanupError{Err: closeErr}
			}
			err = errors.Join(&tunnel.ProtocolError{Code: tunnelv1.InvalidMessage}, cleanup)
		}
		f.observe(ctx, operation, err, started)
		if err == nil {
			conn := &serviceForwardingConn{Conn: stream, unregister: unregister, session: session, transport: transport, header: header}
			if peerOpening {
				f.mu.Lock()
				if entry := f.sessions[target.key()]; entry != nil && entry.session == session {
					conn.packets = entry.packets
				}
				f.mu.Unlock()
			}
			return conn, nil
		}
		unregister()
		var rejected *tunnel.ProtocolError
		if errors.As(err, &rejected) || ctx.Err() != nil || session.Err() == nil && f.currentSession(target.key(), session) {
			return nil, err
		}
		err = errors.Join(err, f.invalidate(ctx, target.key(), session))
		// commands address reservations on one authenticated session. replacing
		// that session cannot restore the command's owner, even before bytes.
		if command || !reused || attempt == 1 {
			return nil, err
		}
	}
}

type serviceForwardingConn struct {
	net.Conn
	packets    *peer.SharedSession
	session    *tunnel.Session
	transport  tunnel.Transport
	header     tunnelv1.ServiceForwardingHeader
	unregister func()
	closeOnce  sync.Once
	closeErr   error
}

func (c *serviceForwardingConn) Close() error {
	c.closeOnce.Do(func() {
		c.unregister()
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *serviceForwardingConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}

func privateRelayRef(header tunnelv1.ServiceForwardingHeader, relay ingressv1.ServiceRelay) tunnelv1.ServicePublisherConnectionRef {
	// service and run come from the selected private projection; this relay
	// member supplies only its assignment and relay service identity.
	return tunnelv1.ServicePublisherConnectionRef{ServiceID: header.ServiceID, ServiceRunID: header.ServiceRunID, RunNumber: header.RunNumber,
		PublisherConnectionID: relay.PublisherConnectionId, ConnectionSlot: uint8(relay.ConnectionSlot),
		ConnectionAssignmentRevision: uint64(relay.ConnectionAssignmentRevision), RelayServiceID: relay.RelayServiceId}
}
