package ingress

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func (f *Forwarder) openServicePeer(ctx context.Context, relay ingressv1.ServiceRelay, header tunnelv1.ServiceForwardingHeader, reserve func(context.Context) error) (net.Conn, error) {
	legacy := header
	legacy.Peer = nil
	select {
	case f.peerCapacity <- struct{}{}:
	default:
		// peer optimization capacity cannot reject ordinary visitor traffic.
		return f.openServiceRelay(ctx, relay, legacy, reserve)
	}
	release := true
	defer func() {
		if release {
			<-f.peerCapacity
		}
	}()
	offer := *header.Peer
	offer.Direct = f.peerSocket != nil && !f.peerConnectivity.DisableDirect
	header.Peer = &offer
	outer, err := f.openServiceRelay(ctx, relay, header, reserve)
	if err != nil {
		var unsupported *tunnel.ProtocolError
		var cleanup *tunnel.SessionCleanupError
		if errors.As(err, &unsupported) && unsupported.Code == tunnelv1.InvalidMessage && !errors.As(err, &cleanup) && ctx.Err() == nil {
			return f.openServiceRelay(ctx, relay, legacy, reserve)
		}
		return nil, err
	}
	trust := f.peerTLS.Clone()
	trust.ServerName = offer.ServerName
	connection := peer.NewForwardingConn(f.context, outer, peer.ForwardingOptions{
		TLS: trust, Socket: f.peerSocket, Direct: offer.Direct,
		PathSelection: f.peerMode, Connectivity: f.peerConnectivity,
		RelayAddresses: [2]string{relay.RelayAddress, ""},
		EndRelay: func(ctx context.Context) error {
			until, _ := ctx.Deadline()
			if err := outer.SetWriteDeadline(until); err != nil {
				return err
			}
			return outer.(*serviceForwardingConn).CloseWrite()
		},
	})
	owned := &servicePeerConn{ForwardingConn: connection, owner: f}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil, errors.Join(net.ErrClosed, connection.Close())
	}
	f.peers[owned] = struct{}{}
	f.mu.Unlock()
	release = false
	if err := connection.Handshake(ctx); err != nil {
		return nil, &tunnel.OpeningError{Step: "open_publisher_peer", Err: errors.Join(err, owned.Close())}
	}
	return owned, nil
}

type servicePeerConn struct {
	*peer.ForwardingConn
	owner *Forwarder
	once  sync.Once
	err   error
}

func (c *servicePeerConn) Close() error {
	c.once.Do(func() {
		c.err = c.ForwardingConn.Close()
		c.owner.mu.Lock()
		delete(c.owner.peers, c)
		c.owner.mu.Unlock()
		<-c.owner.peerCapacity
	})
	return c.err
}
