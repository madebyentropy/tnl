package tunnelv1

import (
	"errors"
	"io"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

type PeerControlKind string

const (
	PeerControlCapacity PeerControlKind = "capacity"
	PeerControlRenew    PeerControlKind = "renew"
	PeerControlActivate PeerControlKind = "activate"
)

// PeerControlMessage carries bounded exchanges on an authenticated inner session.
// role owners validate the exact visitor or delegation before acting.
type PeerControlMessage struct {
	Number              uint64                   `json:"number"`
	Kind                PeerControlKind          `json:"kind"`
	Reply               bool                     `json:"reply,omitempty"`
	Code                ErrorCode                `json:"code,omitempty"`
	Deadline            time.Time                `json:"deadline"`
	VisitorConnectionID string                   `json:"visitor_connection_id,omitempty"`
	Header              *ServiceForwardingHeader `json:"header,omitempty"`
	Proof               []byte                   `json:"proof,omitempty"`
}

func (m PeerControlMessage) Validate() error {
	if m.Number == 0 || m.Deadline.IsZero() || m.Kind != PeerControlCapacity && m.Kind != PeerControlRenew && m.Kind != PeerControlActivate {
		return errors.New("tunnelv1: invalid peer control exchange")
	}
	if m.Reply {
		if m.Code != "" && !validErrorCode(m.Code) {
			return errors.New("tunnelv1: invalid peer control result")
		}
		if m.VisitorConnectionID != "" || m.Header != nil || len(m.Proof) != 0 {
			return errors.New("tunnelv1: peer result contains request state")
		}
		return nil
	}
	if m.Code != "" {
		return errors.New("tunnelv1: request contains a result")
	}
	if m.Kind == PeerControlCapacity {
		if !opaqueid.Valid(m.VisitorConnectionID, opaqueid.VisitorConnectionPrefix) || m.Header != nil || len(m.Proof) != 0 {
			return errors.New("tunnelv1: invalid peer capacity request")
		}
	} else if m.Header == nil || m.Header.Validate() != nil || m.Header.Kind != ServicePeerCarrierStream || m.VisitorConnectionID != "" ||
		m.Kind == PeerControlRenew && (m.Header.Peer.Mode != ServicePeerRenew || len(m.Proof) != 32) ||
		m.Kind == PeerControlActivate && (m.Header.Peer.Mode != ServicePeerCarrier || len(m.Proof) != 0) {
		return errors.New("tunnelv1: invalid peer renewal")
	}
	return nil
}

func WritePeerControl(w io.Writer, m PeerControlMessage) error {
	if err := m.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, m, MaxServiceHeaderBytes+1024)
}

func ReadPeerControl(r io.Reader) (PeerControlMessage, error) {
	var m PeerControlMessage
	if err := readJSONFrame(r, &m, MaxServiceHeaderBytes+1024); err != nil {
		return m, err
	}
	return m, m.Validate()
}
