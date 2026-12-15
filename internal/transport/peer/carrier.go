// package peer owns packet delivery for one end-to-end QUIC session. role owners
// supply already-authorized carriers and the pair's stable endpoint-only key.
// this package does not select a publisher, grant access, or dial a target.
package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// ErrFrameDropped means the carrier declined this frame without failing.
// only this exact result is nonterminal; a joined failure still retires it.
var ErrFrameDropped = errors.New("peer frame dropped locally")

// Carrier moves bounded frames. Close must interrupt Send and Receive. a carrier
// belongs exclusively to its endpoint; it must not close a shared relay session.
type Carrier interface {
	Send(context.Context, []byte) error
	Receive(context.Context) ([]byte, error)
	Close() error
}

// WithCarrierClose transfers retirement to the leg owner. keep the packet
// registration visible for bounded bursts, size probes and observations.
func WithCarrierClose(c Carrier, closeOwner func() error) Carrier {
	if d, ok := c.(*SharedDatagramCarrier); ok {
		return &SharedDatagramCarrier{owner: d.owner, peer: d.peer, closeOwner: closeOwner}
	}
	return &ownedCarrier{Carrier: c, close: closeOwner}
}

type ownedCarrier struct {
	Carrier
	close func() error
}

func (c *ownedCarrier) Close() error { return c.close() }

// StreamCarrier preserves packet boundaries over a dedicated WSS/yamux stream.
// only the endpoint's writer calls Send; Receive runs independently.
type StreamCarrier struct {
	Conn net.Conn
	once sync.Once
	err  error
}

func (c *StreamCarrier) Send(ctx context.Context, b []byte) error {
	return c.sendFramed(ctx, func() error { return tunnelv1.WritePeerFrame(c.Conn, b) })
}

func (c *StreamCarrier) sendFramed(ctx context.Context, write func() error) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(time.Second)
	}
	if err := c.Conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.Conn.SetWriteDeadline(time.Now())
		close(done)
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()
	return write()
}

func (c *StreamCarrier) Receive(ctx context.Context) ([]byte, error) {
	stop := interruptOnCancel(ctx, c.Close)
	defer stop()
	return tunnelv1.ReadPeerFrame(c.Conn)
}

func interruptOnCancel(ctx context.Context, interrupt func() error) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = interrupt()
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func (c *StreamCarrier) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close() })
	return c.err
}
