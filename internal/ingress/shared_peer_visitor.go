package ingress

import (
	"context"
	"errors"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func interruptPeerVisitorSetup(ctx context.Context, stream muxsession.Stream) func() error {
	done := make(chan struct{})
	var err error
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		err = stream.Reset(0)
	})
	return func() error {
		if !stop() {
			<-done
		}
		return err
	}
}

// setup owns only these two streams. transfer joins its cancellation callbacks
// before clearing deadlines; the peer session belongs to the independent run.
func openPeerVisitorDelivery(ctx, life context.Context, session muxsession.Session, h tunnelv1.ServiceForwardingHeader, drainTimeout time.Duration) (_ *peer.DeliveryConn, result error) {
	var created, introduced, accepted time.Duration
	defer func() {
		if diagnostic := visitorDiagnosticFrom(ctx); diagnostic != nil {
			diagnostic.peerAdmission.Create, diagnostic.peerAdmission.Introduction, diagnostic.peerAdmission.Acceptance = created, introduced, accepted
		}
	}()
	until, bounded := ctx.Deadline()
	if !bounded || ctx.Err() != nil {
		return nil, errors.Join(ErrServiceAdmission, context.Cause(ctx))
	}
	h.TraceContext = observability.WireTrace(ctx)
	var streams []muxsession.Stream
	var joins []func() error
	joined := false
	join := func() error {
		if joined {
			return nil
		}
		joined = true
		var err error
		for _, finish := range joins {
			err = errors.Join(err, finish())
		}
		return err
	}
	defer func() {
		result = errors.Join(result, join())
		if result != nil {
			for _, stream := range streams {
				if err := stream.Reset(0); err != nil {
					result = errors.Join(result, &tunnel.SessionCleanupError{Err: err})
				}
			}
		}
	}()
	for index := range 2 {
		before := time.Now()
		stream, err := session.OpenStream(ctx)
		created += time.Since(before)
		if err != nil {
			return nil, err
		}
		streams = append(streams, stream)
		joins = append(joins, interruptPeerVisitorSetup(ctx, stream))
		if err = stream.SetDeadline(until); err != nil {
			return nil, err
		}
		before = time.Now()
		if index == 0 {
			err = tunnelv1.WriteServiceForwardingHeader(stream, h)
		} else {
			err = tunnelv1.WriteServicePeerFinish(stream, tunnelv1.ServicePeerFinish{
				ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerFinishStream, PeerID: h.Peer.PeerID, VisitorConnectionID: h.VisitorConnectionID,
			})
		}
		introduced += time.Since(before)
		if err != nil {
			return nil, errors.Join(err, context.Cause(ctx))
		}
	}
	for _, stream := range streams {
		before := time.Now()
		frame, err := tunnelv1.ReadReturnFrame(stream)
		accepted += time.Since(before)
		if err == nil && frame.Kind != tunnelv1.ReturnAccepted {
			err = &tunnel.ProtocolError{Code: frame.Code}
		}
		if err != nil {
			return nil, &tunnel.OpeningError{Step: "admit_peer_visitor", Err: errors.Join(err, context.Cause(ctx))}
		}
	}
	if err := errors.Join(join(), context.Cause(ctx)); err != nil {
		return nil, err
	}
	for _, stream := range streams {
		if err := stream.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return peer.NewDeliveryConn(life, streams[0], streams[1], false, drainTimeout)
}
