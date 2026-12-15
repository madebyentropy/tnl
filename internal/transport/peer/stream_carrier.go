package peer

import (
	"context"
	"net"
	"sync"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// Carrier reserves the registered pair without starting its stream introduction
// deadline. open selects the stream initiator; the other endpoint accepts. the
// first send establishes an initiated stream. reads stay passive until then,
// so preparation cannot race an introduction ahead of the remote registration.
// the accepting side drops sends until its reader accepts the introduction;
// waiting for the initiator must not spend a packet's write deadline.
// Close retires the registration and interrupts setup without closing the
// borrowed outer session.
func (p *StreamPair) Carrier(open bool) *registeredStreamCarrier {
	return &registeredStreamCarrier{pair: p, open: open, ready: make(chan struct{})}
}

type registeredStreamCarrier struct {
	pair  *StreamPair
	open  bool
	once  sync.Once
	live  *SharedStreamCarrier
	err   error
	ready chan struct{}
}

func (c *registeredStreamCarrier) carrier(ctx context.Context, send bool) (*SharedStreamCarrier, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !c.open && send {
		select {
		case <-c.pair.done:
			return nil, net.ErrClosed
		case <-c.ready:
			return c.live, c.err
		default:
			return nil, nil
		}
	}
	if !c.open || send {
		c.once.Do(func() {
			defer close(c.ready)
			if c.open {
				c.live, c.err = c.pair.Open(ctx)
			} else {
				c.live, c.err = c.pair.Accept(ctx)
			}
		})
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-c.pair.done:
		return nil, net.ErrClosed
	case <-c.ready:
	}
	return c.live, c.err
}

func (c *registeredStreamCarrier) Send(ctx context.Context, frame []byte) error {
	// a QUIC peer may be probing across a mixed bridge, or still have
	// size evidence from before the other leg switched to a stream.
	if len(frame) > tunnelv1.MaxPeerFrameBytes {
		if _, err := tunnelv1.ParseRelayPeerPacket(frame); err == nil {
			return ErrFrameDropped
		}
		return tunnelv1.ErrPeerPacket
	}
	live, err := c.carrier(ctx, true)
	if err != nil {
		return err
	}
	if live == nil {
		return ErrFrameDropped
	}
	return live.Send(ctx, frame)
}

func (c *registeredStreamCarrier) Receive(ctx context.Context) ([]byte, error) {
	live, err := c.carrier(ctx, false)
	if err != nil {
		return nil, err
	}
	return live.Receive(ctx)
}

func (c *registeredStreamCarrier) receiveForward(ctx context.Context) (queuedFrame, error) {
	live, err := c.carrier(ctx, false)
	if err != nil {
		return queuedFrame{}, err
	}
	return live.receive(ctx)
}

func (c *registeredStreamCarrier) Close() error { return c.pair.Close() }
