package relay

import (
	"context"
	"net"

	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type publisherOpenKind uint8

const (
	publisherVisitorOpen publisherOpenKind = iota + 1
	publisherPeerOpen
)

// openForwarding charges pending work through physical cleanup, including an
// opening that races publisher drain. the caller owns the accepted stream.
func (c *serviceConnection) openForwarding(ctx context.Context, header tunnelv1.ServiceForwardingHeader, kind publisherOpenKind) (net.Conn, bool, tunnelv1.ErrorCode, error) {
	if err := c.paths.beginOpenKind(kind == publisherPeerOpen); err != nil {
		code := tunnelv1.DrainingPublisherConnection
		if kind == publisherPeerOpen {
			code = tunnelv1.Unavailable
		}
		return nil, false, code, nil
	}
	stream, accepted, err := c.paths.session.OpenServiceForwardingDelivery(ctx, header)
	publisher, err := c.paths.finishOpenKind(stream, err, kind == publisherPeerOpen)
	if err != nil {
		code := tunnelv1.Unavailable
		if kind == publisherPeerOpen && ctx.Err() == nil && tunnel.ServicePeerUnsupportedOnly(err) {
			code = tunnelv1.ServicePeerUnsupported
		}
		return nil, false, code, err
	}
	return publisher, accepted, "", nil
}
