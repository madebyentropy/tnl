package tunnel

import (
	"context"
	"errors"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// OpeningError retains the exact retry boundary even when no stream is returned.
// VisitorBytes excludes framing and, on ingress openings, PROXY metadata.
type OpeningError struct {
	Step         string
	Committed    bool
	VisitorBytes int64
	Err          error
}

func (e *OpeningError) Error() string { return "open visitor stream: " + e.Err.Error() }
func (e *OpeningError) Unwrap() error { return e.Err }

// service openings retain their metadata-only acceptance boundary.
func (s *Session) OpenServiceForwardingStream(ctx context.Context, h tunnelv1.ServiceForwardingHeader) (muxsession.Stream, error) {
	stream, _, err := s.OpenServiceForwardingDelivery(ctx, h)
	return stream, err
}

// OpenServiceForwardingDelivery returns the publisher's explicit peer capability.
// ordinary acceptance never implies support for peer packet framing.
func (s *Session) OpenServiceForwardingDelivery(ctx context.Context, h tunnelv1.ServiceForwardingHeader) (muxsession.Stream, bool, error) {
	h.TraceContext = observability.WireTrace(ctx)
	return s.openStream(ctx, func(w muxsession.Stream) (int, error) {
		if err := h.Validate(); err != nil {
			return 0, err
		}
		if h.Kind == tunnelv1.ServicePeerCarrierStream && h.Peer.Mode == tunnelv1.ServicePeerCarrier {
			if err := probeServicePeer(w); err != nil {
				return 0, err
			}
		}
		return tunnelv1.WriteServiceOpening(w, h)
	})
}

func (s *Session) openStream(ctx context.Context, write func(muxsession.Stream) (int, error)) (result muxsession.Stream, peer bool, err error) {
	stream, err := s.transport.OpenStream(ctx)
	if err != nil {
		return nil, false, &OpeningError{Step: "open_stream", Err: err}
	}
	step := "set_deadline"
	written := 0
	defer func() {
		if err != nil {
			result = nil
			peer = false
			var cleanup error
			if closeErr := stream.Close(); closeErr != nil {
				cleanup = &SessionCleanupError{Err: closeErr}
			}
			err = &OpeningError{Step: step, Committed: written > 0, VisitorBytes: int64(written), Err: errors.Join(controlContextError(ctx, err), cleanup)}
		}
	}()
	finish, err := setupDeadline(ctx, stream)
	if err != nil {
		return nil, false, err
	}
	defer func() { err = errors.Join(err, finish(err == nil)) }()
	step = "write_opening"
	written, err = write(stream)
	if err != nil {
		return nil, false, err
	}
	step = "wait_for_ack"
	response := &returnStream{Stream: stream}
	if err := response.accept(); err != nil {
		return nil, false, err
	}
	step = "clear_deadline"
	return response, response.peer, nil
}
