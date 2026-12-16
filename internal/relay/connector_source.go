package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

var errConnectorSocketSourceChanged = &tunnel.ProtocolError{Code: tunnelv1.StaleNetworkBinding}
var errConnectorSocketSource = errors.New("relay: invalid connector socket source")

// validation failure after an accepted source was pinned is evidence of a
// changed binding, not an independent authorization denial.
type connectorSocketSourceChange struct{ validation error }

func (e *connectorSocketSourceChange) Error() string {
	return "relay: accepted connector socket source changed: " + e.validation.Error()
}

func (e *connectorSocketSourceChange) Unwrap() []error {
	return []error{errConnectorSocketSourceChanged, e.validation}
}

// connectorSocketSource binds a publisher or connector transport to its accepted IP.
// QUIC may change RemoteAddr without closing; a detected change is irreversible
// for this carrier, even if the socket later returns to its original address.
type connectorSocketSource struct {
	peer  muxsession.AcceptedPeer
	ip    netip.Addr
	stale atomic.Bool
}

func newConnectorSocketSource(accepted muxsession.AcceptedPeer) (*connectorSocketSource, error) {
	ip, err := connectorSocketIP(accepted)
	if err != nil {
		return nil, err
	}
	if _, udp := accepted.RemoteAddr().(*net.UDPAddr); udp {
		bound, ok := accepted.(muxsession.IPBoundPeer)
		if !ok || !bound.RemoteIPBound() {
			return nil, errConnectorSocketSource
		}
	}
	return &connectorSocketSource{peer: accepted, ip: ip}, nil
}

func connectorSocketIP(accepted muxsession.AcceptedPeer) (netip.Addr, error) {
	if accepted == nil {
		return netip.Addr{}, errConnectorSocketSource
	}
	var ip netip.Addr
	switch socket := accepted.RemoteAddr().(type) {
	case *net.TCPAddr:
		if socket == nil || socket.Zone != "" || socket.Port < 0 || socket.Port > 65535 {
			return netip.Addr{}, errConnectorSocketSource
		}
		ip = socket.AddrPort().Addr()
	case *net.UDPAddr:
		if socket == nil || socket.Zone != "" || socket.Port < 0 || socket.Port > 65535 {
			return netip.Addr{}, errConnectorSocketSource
		}
		ip = socket.AddrPort().Addr()
	default:
		return netip.Addr{}, errConnectorSocketSource
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return netip.Addr{}, errConnectorSocketSource
	}
	return ip, nil
}

func (s *connectorSocketSource) check() error {
	if s == nil {
		return nil
	}
	if s.stale.Load() {
		return errConnectorSocketSourceChanged
	}
	ip, err := connectorSocketIP(s.peer)
	if err != nil || ip != s.ip {
		s.stale.Store(true)
		if err != nil {
			return &connectorSocketSourceChange{validation: err}
		}
		return errConnectorSocketSourceChanged
	}
	if s.stale.Load() {
		return errConnectorSocketSourceChanged
	}
	return nil
}

// connectorSourceCarrier checks source authority at each packet operation, not
// just at renewal. an entered framed write finishes with its original context;
// a post-write check retires that carrier rather than reusing a partial stream.
// input is checked again after a blocking read, before it can reach forwarding.
// these checks are defense in depth: an outer QUIC transport must reject an IP
// change before dispatching frames. RemoteAddr checks alone cannot enforce that.
type connectorSourceCarrier struct {
	peer.Carrier
	source *connectorSocketSource
}

// connectorBindingCarrier owns physical readiness and source checks. its bridge
// supplies packet admission; the carrier keeps no copy of binding authority.
// it never validates an endpoint MAC or holds SessionKey.
type connectorBindingCarrier struct {
	peer.Carrier
	source      *connectorSocketSource
	admitPacket func(tunnelv1.PeerPacket) bool
	ready       atomic.Bool
	cancel      context.CancelFunc
	observer    ConnectorDeliveryObserver
}

func newConnectorBindingCarrier(carrier peer.Carrier, source *connectorSocketSource, admit func(tunnelv1.PeerPacket) bool, cancel context.CancelFunc) *connectorBindingCarrier {
	return &connectorBindingCarrier{Carrier: &connectorSourceCarrier{Carrier: carrier, source: source}, source: source, admitPacket: admit, cancel: cancel}
}

func (c *connectorBindingCarrier) permits(frame *peer.ForwardDatagram) bool {
	packet, valid := frame.Header()
	return valid && c.admitPacket(packet)
}

func (c *connectorBindingCarrier) Send(ctx context.Context, frame []byte) error {
	if err := c.source.check(); err != nil {
		return err
	}
	// a TLS stream introduces itself with its first authenticated packet.
	// publisher probes before then are dropped, never queued or replayed.
	if !c.ready.Load() || !c.permits(&peer.ForwardDatagram{Data: frame}) {
		return context.Cause(ctx)
	}
	err := c.Carrier.Send(ctx, frame)
	if err == peer.ErrFrameDropped {
		return err
	}
	if c.observer != nil {
		c.observer.ObserveRelayConnectorPacket(true, len(frame), err)
	}
	if err != nil && !errors.Is(err, errConnectorSocketSourceChanged) {
		c.cancel()
	}
	return err
}

func (c *connectorBindingCarrier) Receive(ctx context.Context) ([]byte, error) {
	for {
		frame, err := c.Carrier.Receive(ctx)
		if err != nil {
			c.readFailed(err)
			return nil, err
		}
		if c.admitRead(&peer.ForwardDatagram{Data: frame}) {
			return frame, nil
		}
	}
}

func (c *connectorBindingCarrier) readFailed(err error) {
	if c.observer != nil {
		c.observer.ObserveRelayConnectorPacket(false, 0, err)
	}
	if !errors.Is(err, errConnectorSocketSourceChanged) {
		c.cancel()
	}
}

func (c *connectorBindingCarrier) admitRead(frame *peer.ForwardDatagram) bool {
	if !c.permits(frame) {
		return false
	}
	c.ready.Store(true)
	if c.observer != nil {
		c.observer.ObserveRelayConnectorPacket(false, len(frame.Data), nil)
	}
	return true
}

// preserve the packet owner's buffer lifetime through the source fence.
// the destination accounts for each physically submitted record.
type connectorPackets struct {
	*connectorBindingCarrier
	packets peer.BatchCarrier
}

func (c *connectorBindingCarrier) forwardingCarrier() peer.Carrier {
	if source, ok := c.Carrier.(*connectorSourceCarrier); ok {
		if packets, ok := source.Carrier.(peer.BatchCarrier); ok {
			return &connectorPackets{c, packets}
		}
	}
	return c
}

func (c *connectorPackets) SendPacketsBefore(ctx context.Context, frames []peer.ForwardDatagram, until time.Time, retired context.Context) error {
	if err := c.source.check(); err != nil {
		return err
	}
	if len(frames) > muxsession.DatagramBurst {
		return peer.ErrConfiguration
	}
	n := 0
	var sizes [muxsession.DatagramBurst]int
	for i := range frames {
		if c.ready.Load() && c.permits(&frames[i]) {
			// keep rejected records in the suffix for the caller to release.
			sizes[n] = len(frames[i].Data)
			if i != n {
				frames[n], frames[i] = frames[i], frames[n]
			}
			n++
		}
	}
	if n == 0 {
		return context.Cause(ctx)
	}
	err := c.packets.SendPacketsBefore(ctx, frames[:n], until, retired)
	if changed := c.source.check(); changed != nil {
		err = errors.Join(err, changed)
	}
	// the shared writer accounts for each physical submission.
	if err != nil && err != peer.ErrFrameDropped {
		if c.observer != nil {
			// a stream failure ends one physical write. complete frames in
			// its prefix were already counted by the stream writer.
			if _, udp := c.packets.(*peer.SharedDatagramCarrier); !udp {
				n = 1
			}
			for _, size := range sizes[:n] {
				c.observer.ObserveRelayConnectorPacket(true, size, err)
			}
		}
		if !errors.Is(err, errConnectorSocketSourceChanged) {
			c.cancel()
		}
	}
	return err
}

func (c *connectorPackets) ReceivePackets(ctx context.Context, dst []peer.ForwardDatagram) (int, error) {
	for {
		if err := c.source.check(); err != nil {
			c.readFailed(err)
			return 0, err
		}
		n, err := c.packets.ReceivePackets(ctx, dst)
		if changed := c.source.check(); changed != nil {
			err = errors.Join(err, changed)
		}
		if err != nil {
			for i := range n {
				dst[i].Release()
			}
			c.readFailed(err)
			return 0, err
		}
		count := 0
		for i := range n {
			if c.admitRead(&dst[i]) {
				if i != count {
					dst[count] = dst[i]
				}
				count++
			} else {
				dst[i].Release()
			}
		}
		clear(dst[count:n])
		if count > 0 || n == 0 {
			return count, nil
		}
	}
}

func (c *connectorBindingCarrier) Close() error {
	// source migration retires packets but leaves the bounded control stream
	// alive to report the exact stale result, rather than an outer close.
	if !errors.Is(c.source.check(), errConnectorSocketSourceChanged) {
		c.cancel()
	}
	return c.Carrier.Close()
}

func (c *connectorSourceCarrier) Send(ctx context.Context, frame []byte) error {
	if err := c.source.check(); err != nil {
		return err
	}
	err := c.Carrier.Send(ctx, frame)
	if changed := c.source.check(); changed != nil {
		return errors.Join(err, changed)
	}
	return err
}

func (c *connectorSourceCarrier) Receive(ctx context.Context) ([]byte, error) {
	if err := c.source.check(); err != nil {
		return nil, err
	}
	frame, err := c.Carrier.Receive(ctx)
	if err = errors.Join(err, c.source.check()); err != nil {
		return nil, err
	}
	return frame, nil
}
