package tunnel

import (
	"io"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// a zero-length header has an explicit stream-local InvalidMessage response in
// released relays and publisher dispatchers (v0.2.0-rc.10). probe only on an
// authenticated session, before sending a carrier header or bootstrap bytes.
// an upgraded reader acknowledges the probe, then reads the real header on the
// same stream. this grants no authority and changes no ordinary opening.
func probeServicePeer(stream io.ReadWriter) error {
	if err := tunnelv1.WriteServicePeerProbe(stream); err != nil {
		return err
	}
	reply, err := tunnelv1.ReadReturnFrame(stream)
	if err != nil {
		return err
	}
	if reply.Kind == tunnelv1.ReturnPeerAccepted {
		return nil
	}
	if reply.Kind == tunnelv1.ReturnRejected {
		code := reply.Code
		if code == tunnelv1.InvalidMessage {
			code = tunnelv1.ServicePeerUnsupported
		}
		return &ProtocolError{Code: code}
	}
	return tunnelv1.ErrReturnFrame
}

// consume at most one probe; repeated zero frames are malformed headers.
func readServicePeerPrefix(stream io.ReadWriter) ([4]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(stream, prefix[:]); err != nil {
		return prefix, err
	}
	if prefix != [4]byte{} {
		return prefix, nil
	}
	if err := tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
		return prefix, err
	}
	_, err := io.ReadFull(stream, prefix[:])
	return prefix, err
}
