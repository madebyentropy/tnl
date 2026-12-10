package service

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// forwardingVisitor keeps public admission attached to one stable connection
// identity. connector permissions and service targets never enter this adapter.
type forwardingVisitor struct {
	net.Conn
	peer    *peer.ForwardingConn
	end     func(context.Context) error
	release func()
	once    sync.Once
	err     error
}

func (c *Claimed) newForwardingVisitor(incoming *tunnel.IncomingServiceForwardingStream) (*forwardingVisitor, tunnelv1.ErrorCode) {
	v := &forwardingVisitor{Conn: incoming.Stream(), end: incoming.CloseWrite}
	offer := incoming.Header.Peer
	if offer == nil {
		return v, ""
	}
	b := c.bound
	if offer.ServerName != b.prepared.managedHostname && (b.prepared.runHostname == "" || offer.ServerName != b.prepared.runHostname) {
		return nil, tunnelv1.InvalidMessage
	}
	b.mu.Lock()
	if !b.currentLocked(c.ref) || b.ingressPeers >= b.resourceLimits().IngressPeers {
		b.mu.Unlock()
		// this is optimization capacity, not visitor capacity. the sender can
		// use ordinary forwarding without disturbing any admitted peer.
		return nil, tunnelv1.InvalidMessage
	}
	b.ingressPeers++
	addresses := [2]string{b.connections[0].RelayAddress, b.connections[1].RelayAddress}
	b.mu.Unlock()
	v.release = func() { b.mu.Lock(); b.ingressPeers--; b.mu.Unlock() }
	v.peer = peer.NewForwardingConn(incoming.Context(), incoming.Stream(), peer.ForwardingOptions{
		EndRelay: incoming.CloseWrite,
		Server:   true, Direct: offer.Direct, Socket: b.peerSocket,
		PathSelection: b.pathSelection, Connectivity: b.connectivityOptions, RelayAddresses: addresses,
		TLS: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != offer.ServerName {
				return nil, ErrPrivateStream
			}
			return b.prepared.currentCertificate()
		}},
	})
	v.Conn = v.peer
	v.end = func(context.Context) error { return v.peer.CloseWrite() }
	return v, ""
}

func (v *forwardingVisitor) prepare(ctx context.Context, header tunnelv1.ServiceForwardingHeader) error {
	if v.peer == nil {
		return nil
	}
	until := peerDeadline(time.Now().Add(10*time.Second), peerDeadline(header.ExpiresAt, header.ServingUntil))
	setup, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	return v.peer.Handshake(setup)
}

func (v *forwardingVisitor) Close() error {
	v.once.Do(func() {
		v.err = v.Conn.Close()
		if v.release != nil {
			v.release()
		}
	})
	return v.err
}
