package tunnelv1

import (
	"errors"
	"io"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

const (
	ServicePeerALPN   = "tnl-service-peer/1"
	IngressPeerPrefix = "ipp_"
)

// ServicePeerOffer requests encrypted peer delivery after ordinary forwarding
// acceptance. it grants no visitor access and carries no visitor bytes.
type ServicePeerOffer struct {
	ServerName string `json:"server_name"`
	Direct     bool   `json:"direct"`
}

// ServicePeerParameters travel inside publisher-authenticated TLS on the
// admitted forwarding stream. the packet key is a TLS exporter, not a wire field.
type ServicePeerParameters struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	PairID          string `json:"pair_id"`
	DeliveryID      string `json:"delivery_id"`
	Direct          bool   `json:"direct"`
}

func (p ServicePeerParameters) Validate() error {
	if p.ProtocolVersion != Version || !opaqueid.Valid(p.PairID, IngressPeerPrefix) {
		return errors.New("tunnelv1: invalid service peer parameters")
	}
	_, err := ParsePeerDeliveryIdentifier(p.DeliveryID)
	return err
}

func WriteServicePeerParameters(w io.Writer, p ServicePeerParameters) error {
	if err := p.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, p, 1024)
}

func ReadServicePeerParameters(r io.Reader) (ServicePeerParameters, error) {
	var p ServicePeerParameters
	if err := readJSONFrame(r, &p, 1024); err != nil {
		return p, err
	}
	return p, p.Validate()
}

// the marker opens the sole inner visitor stream without sending visitor bytes.
func WriteServicePeerReady(w io.Writer) error {
	n, err := w.Write([]byte{Version})
	if err == nil && n != 1 {
		err = io.ErrShortWrite
	}
	return err
}

func ReadServicePeerReady(r io.Reader) error {
	var marker [1]byte
	if _, err := io.ReadFull(r, marker[:]); err != nil {
		return err
	}
	if marker[0] != Version {
		return errors.New("tunnelv1: invalid service peer marker")
	}
	return nil
}
