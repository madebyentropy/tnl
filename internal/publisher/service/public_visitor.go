package service

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// publicVisitorDelivery borrows the caller's transport and worker lifetime.
// ordinary forwarding and shared peers keep their own acceptance/completion wire.
type publicVisitorDelivery struct {
	connection      net.Conn
	accept          func() error
	reject          func(tunnelv1.ErrorCode) error
	closeWrite      func(context.Context) error
	interrupt       func()
	reserveCapacity func(context.Context) error
	transport       tunnel.Transport
	packets         *peer.Endpoint
}

// public stream resets, including local admission resets, affect one visitor.
// physical cleanup markers and independent joined errors still reach the owner.
func publicVisitorRoutineError(err error) bool {
	return visitorRoutineError(err, true)
}

// admitPublicVisitor reserves before acknowledging. the returned operation must
// run under the caller's joined worker owner; its result contains retirement,
// while application failures remain visitor-local. physical cleanup always
// precedes returning either pending HTTP or final stream credit.
// callers check the exact assignment at opening; subsequent peer work can
// outlive that assignment under the peer's existing run authority.
func (b *Bound) admitPublicVisitor(ctx context.Context, ref tunnelv1.ServicePublisherConnectionRef, header tunnelv1.ServiceForwardingHeader, delivery publicVisitorDelivery) (func() error, error) {
	if b.prepared.managedProtocol == config.ProtocolHTTP && header.PublicService != nil {
		diagnostic := &publicVisitorDiagnostic{started: time.Now(), step: "reserve", header: header, transport: delivery.transport, packets: delivery.packets, socket: b.peerSocket, summaryBudget: b.diagnosticBudget}
		ctx = context.WithValue(ctx, publicVisitorDiagnosticKey{}, diagnostic)
		visitor, code := b.reserveHTTP(ctx, ref, delivery.connection, header, delivery.interrupt)
		if visitor == nil {
			err := delivery.reject(code)
			cleanup := delivery.connection.Close()
			diagnostic.finish(ctx, errors.Join(&tunnel.ProtocolError{Code: code}, err))
			return nil, errors.Join(err, cleanup)
		}
		diagnostic.step = "ack_relay"
		if err := delivery.accept(); err != nil {
			diagnostic.finish(ctx, err)
			return nil, errors.Join(err, visitor.http.retire())
		}
		return func() (cleanup error) {
			defer func() { cleanup = visitor.http.retire() }()
			diagnostic.step = "serve"
			err := b.serveBody(visitor.http.ctx, ref, visitor, header, delivery.closeWrite, delivery.reserveCapacity, visitor)
			diagnostic.finish(visitor.http.ctx, err)
			return nil
		}, nil
	}
	release, available := b.reserveStream(ref)
	if !available {
		return nil, errors.Join(delivery.reject(tunnelv1.CapacityExceeded), delivery.connection.Close())
	}
	if err := delivery.accept(); err != nil {
		cleanup := delivery.connection.Close()
		release()
		return nil, errors.Join(err, cleanup)
	}
	return func() (cleanup error) {
		defer release()
		defer func() { cleanup = delivery.connection.Close() }()
		_ = b.serveBody(ctx, ref, delivery.connection, header, delivery.closeWrite, delivery.reserveCapacity, nil)
		return nil
	}, nil
}
