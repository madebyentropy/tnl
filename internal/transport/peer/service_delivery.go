package peer

import (
	"crypto/sha256"
	"errors"
	"net"
	"sync"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// ServiceDelivery binds a registration to one ingress peer and connection
// slot. only the delivery key crosses the relay; the signed bootstrap carries
// the separate, stable endpoint key inside publisher-authenticated TLS.
func ServiceDelivery(h tunnelv1.ServiceForwardingHeader, role uint8, admit func(tunnelv1.PeerPacket) bool) (PairBinding, error) {
	if h.Validate() != nil || h.Peer == nil || h.Peer.Mode != tunnelv1.ServicePeerCarrier || len(h.Peer.DeliveryKey) != 32 || role > 1 {
		return PairBinding{}, ErrConfiguration
	}
	id := sha256.Sum256([]byte("tnl-service-delivery-v2\x00" + h.Peer.PeerID + string([]byte{h.ConnectionSlot})))
	b := PairBinding{
		Delivery: tunnelv1.PeerDelivery{Pair: [16]byte(id[:16]), Generation: h.Peer.Revision},
		Key:      [32]byte(h.Peer.DeliveryKey), Role: role, Path: h.ConnectionSlot, service: true,
	}
	if admit != nil {
		b.grant = &servicePacketGrant{admit}
	}
	return b, nil
}

// the relay copies this one grant into both legs when it opens a circuit.
// equal keys or delivery IDs alone do not imply the same live authority.
type servicePacketGrant struct {
	admit func(tunnelv1.PeerPacket) bool
}

// register before acknowledging activation, so a WSS introduction can never
// arrive before the publisher knows its delivery key.
func (s *SharedSession) RegisterService(h tunnelv1.ServiceForwardingHeader, role uint8, observe PacketObserver, admit func(tunnelv1.PeerPacket) bool) (Carrier, error) {
	if s == nil {
		return nil, ErrConfiguration
	}
	b, err := ServiceDelivery(h, role, nil)
	if err != nil {
		return nil, err
	}
	b.ObservePacket, b.AdmitPacket = observe, admit
	return s.Register(b, role == 0)
}

// the connection now carries only lifetime: EOF, reset or any further byte
// retires this exact registration. other peers keep the shared session.
func BindServiceLifetime(c Carrier, control net.Conn) Carrier {
	return WithCarrierClose(c, watchServiceLifetime(c, control))
}

// RetireServiceLifetime completes the same FIN exchange when ingress rejects
// a candidate after the publisher replied, before or after activation.
func RetireServiceLifetime(control net.Conn) error {
	if _, ok := control.(*bootstrapCarrierConn); !ok {
		// before activation, bootstrap returned no connection. no further
		// TLS data is expected; read the outer stream's end frame directly.
		control = &bootstrapCarrierConn{Conn: control, outer: control}
	}
	// rejected candidates have no carrier slot to classify the joined close.
	return carrierCleanupError(watchServiceLifetime(nil, control)())
}

func watchServiceLifetime(c Carrier, control net.Conn) func() error {
	done := make(chan struct{})
	var retireErr error
	go func() {
		defer close(done)
		var end [1]byte
		_, _ = control.Read(end[:])
		if c != nil {
			retireErr = CloseCarrier(c)
		}
	}()
	return sync.OnceValue(func() error {
		var err error
		if bootstrap, ok := control.(*bootstrapCarrierConn); ok {
			var session muxsession.Session
			switch carrier := c.(type) {
			case *registeredStreamCarrier:
				session = carrier.pair.owner.session
			case *SharedDatagramCarrier:
				session = carrier.owner.outer
			}
			err = bootstrap.closeLifetime(done, session)
		} else {
			err = control.Close()
		}
		<-done
		return errors.Join(err, retireErr)
	})
}
