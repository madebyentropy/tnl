package tunnel

import (
	"context"
	"errors"
	"io"
	"math"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// ReceiveConnectorObservations opens the only publisher-initiated stream, after
// permission negotiation. ALPN selection is supplied explicitly by the owner.
// malformed diagnostics, missing samples and stream failure never call Failed
// on the permission owner. callers own and join this operation.
func ReceiveConnectorObservations(ctx context.Context, session muxsession.Session, protocol string, observe func(tunnelv1.NetworkPathObservation)) error {
	if protocol != tunnelv1.ConnectorObservationALPN {
		return nil
	}
	setup, cancel := context.WithTimeout(ctx, time.Second)
	stream, err := session.OpenStream(setup)
	cancel()
	if err != nil {
		return err
	}
	return observationStream(ctx, stream, func() error {
		if err := stream.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}
		if _, err := stream.Write([]byte{1}); err != nil {
			return err
		}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if err := stream.SetReadDeadline(time.Now().Add(tunnelv1.NetworkPathObservationMaxAge)); err != nil {
				return err
			}
			o, err := tunnelv1.ReadNetworkPathObservation(stream)
			if err != nil && !errors.Is(err, tunnelv1.ErrNetworkPathObservation) {
				return err
			}
			if err == nil {
				observe(o)
			}
			// rate-limit the sole diagnostic reader independently of permissions.
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-ticker.C:
			}
		}
	})
}

// SendConnectorObservations sends no bytes to an unnegotiated peer. observations
// use neither permission pending slots nor its framing gate.
func SendConnectorObservations(ctx context.Context, session muxsession.Session, protocol string, sample func() tunnelv1.NetworkPathObservation) error {
	if protocol != tunnelv1.ConnectorObservationALPN {
		return nil
	}
	stream, err := session.AcceptStream(ctx)
	if err != nil {
		return err
	}
	return observationStream(ctx, stream, func() error {
		if err := stream.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}
		var marker [1]byte
		if _, err := io.ReadFull(stream, marker[:]); err != nil || marker[0] != 1 {
			return errors.Join(err, tunnelv1.ErrNetworkPathObservation)
		}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for number := uint64(1); number < math.MaxUint64; number++ {
			o := sample()
			o.Number = number
			if o.Validate() == nil {
				if err := stream.SetWriteDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
					return err
				}
				if err := tunnelv1.WriteNetworkPathObservation(stream, o); err != nil {
					return err
				}
			}
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-ticker.C:
			}
		}
		return nil
	})
}

func observationStream(ctx context.Context, stream muxsession.Stream, work func() error) error {
	joined := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(joined); _ = stream.Reset(0) })
	defer func() {
		if !stop() {
			<-joined
		} else {
			_ = stream.Reset(0)
		}
	}()
	return work()
}
