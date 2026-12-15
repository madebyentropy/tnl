package tunnelv1

import (
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

const (
	ServicePeerALPN   = "tnl-service-peer/2"
	IngressPeerPrefix = "ipp_"
)

// ServicePeerOffer requests encrypted peer delivery after ordinary forwarding
// acceptance. it grants no visitor access and carries no visitor bytes.
type ServicePeerOffer struct {
	ServerName           string                  `json:"server_name"`
	Direct               bool                    `json:"direct"`
	Mode                 ServicePeerMode         `json:"mode,omitempty"`
	PeerID               string                  `json:"peer_id,omitempty"`
	Revision             uint64                  `json:"revision,omitempty"`
	DeliveryKey          []byte                  `json:"delivery_key,omitempty"`
	Authority            *VisitorSourceAuthority `json:"authority,omitempty"`
	VisitorConnectionIDs []string                `json:"visitor_connection_ids,omitempty"`
}

type ServicePeerMode string

const (
	ServicePeerCarrier      ServicePeerMode = "carrier"
	ServicePeerReserve      ServicePeerMode = "reserve"
	ServicePeerReserveBatch ServicePeerMode = "reserve_batch"
	ServicePeerRelease      ServicePeerMode = "release"
	ServicePeerRenew        ServicePeerMode = "renew"
	ServicePeerVisitor      ServicePeerMode = "visitor"
)

// ServicePeerBootstrap is exchanged only inside publisher-authenticated TLS.
// the source delegation authenticates the ingress/run tuple, not a visitor.
type ServicePeerBootstrap struct {
	Key   []byte `json:"key"`
	Proof []byte `json:"proof"`
}

func (ServicePeerBootstrap) String() string   { return "publisher-authenticated peer bootstrap" }
func (ServicePeerBootstrap) GoString() string { return "publisher-authenticated peer bootstrap" }

type ServicePeerInstalled struct {
	Direct  bool      `json:"direct"`
	Streams int       `json:"streams"`
	Code    ErrorCode `json:"code,omitempty"`
}

func (p ServicePeerInstalled) Validate() error {
	if p.Code != "" {
		if !validErrorCode(p.Code) || p.Direct || p.Streams != 0 {
			return ErrVisitorSourceProof
		}
		return nil
	}
	if p.Streams < 1 || p.Streams > 1<<21 {
		return ErrVisitorSourceProof
	}
	return nil
}

// ServicePeerActivation finishes bootstrap after ingress restores reservations.
// it travels inside the authenticated carrier TLS, before any peer packets.
type ServicePeerActivation struct {
	PeerID   string `json:"peer_id"`
	Revision uint64 `json:"revision"`
}

func (a ServicePeerActivation) Validate() error {
	if !opaqueid.Valid(a.PeerID, IngressPeerPrefix) || a.Revision == 0 {
		return errors.New("tunnelv1: invalid peer carrier activation")
	}
	return nil
}

func WriteServicePeerActivation(w io.Writer, a ServicePeerActivation) error {
	if err := a.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, a, 1024)
}

func ReadServicePeerActivation(r io.Reader) (ServicePeerActivation, error) {
	var a ServicePeerActivation
	if err := readJSONFrame(r, &a, 1024); err != nil {
		return a, err
	}
	return a, a.Validate()
}

func WriteServicePeerBootstrap(w io.Writer, value ServicePeerBootstrap) error {
	if len(value.Key) != 32 || len(value.Proof) != 32 {
		return ErrVisitorSourceProof
	}
	return writeJSONFrame(w, value, 1024)
}

func ReadServicePeerBootstrap(r io.Reader) (ServicePeerBootstrap, error) {
	var value ServicePeerBootstrap
	err := readJSONFrame(r, &value, 1024)
	if err == nil && (len(value.Key) != 32 || len(value.Proof) != 32) {
		err = ErrVisitorSourceProof
	}
	return value, err
}

func WriteServicePeerInstalled(w io.Writer, value ServicePeerInstalled) error {
	if err := value.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, value, 1024)
}

func ReadServicePeerInstalled(r io.Reader) (ServicePeerInstalled, error) {
	var value ServicePeerInstalled
	err := readJSONFrame(r, &value, 1024)
	if err == nil {
		err = value.Validate()
	}
	return value, err
}

func (h ServiceForwardingHeader) ServicePeerSigningBytes(key []byte) ([]byte, error) {
	if h.Validate() != nil || h.Peer == nil || h.Peer.Authority == nil || len(key) != 32 ||
		h.Peer.Mode == ServicePeerCarrier && len(h.Peer.DeliveryKey) != 32 {
		return nil, ErrVisitorSourceProof
	}
	return json.Marshal(struct {
		Peer         string                        `json:"peer_id"`
		Revision     uint64                        `json:"revision"`
		Connection   ServicePublisherConnectionRef `json:"connection"`
		RelayRun     string                        `json:"relay_run_id"`
		RelayID      string                        `json:"relay_id"`
		RelayLease   uint64                        `json:"relay_lease_revision"`
		Hostname     string                        `json:"server_name"`
		Mode         ServicePeerMode               `json:"mode"`
		Direct       bool                          `json:"direct"`
		ExpiresAt    time.Time                     `json:"expires_at"`
		ServingUntil time.Time                     `json:"serving_until"`
		Authority    VisitorSourceAuthority        `json:"authority"`
		DeliveryKey  []byte                        `json:"delivery_key,omitempty"`
		Key          []byte                        `json:"key"`
	}{h.Peer.PeerID, h.Peer.Revision, ServicePublisherConnectionRef{ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: h.RunNumber, PublisherConnectionID: h.PublisherConnectionID, ConnectionSlot: h.ConnectionSlot, ConnectionAssignmentRevision: h.ConnectionAssignmentRevision, RelayServiceID: h.RelayServiceID}, h.RelayRunID, h.RelayID, h.RelayLeaseRevision, h.Peer.ServerName, h.Peer.Mode, h.Peer.Direct, h.ExpiresAt, h.ServingUntil, *h.Peer.Authority, h.Peer.DeliveryKey, key})
}

type ServicePeerFinish struct {
	ProtocolVersion     uint32     `json:"protocol_version"`
	Kind                StreamKind `json:"kind"`
	PeerID              string     `json:"peer_id"`
	VisitorConnectionID string     `json:"visitor_connection_id"`
}

func (f ServicePeerFinish) Validate() error {
	if f.ProtocolVersion != Version || f.Kind != ServicePeerFinishStream || !opaqueid.Valid(f.PeerID, IngressPeerPrefix) || !opaqueid.Valid(f.VisitorConnectionID, opaqueid.VisitorConnectionPrefix) {
		return errors.New("tunnelv1: invalid peer finish stream")
	}
	return nil
}

func WriteServicePeerFinish(w io.Writer, f ServicePeerFinish) error {
	if err := f.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, f, 1024)
}

func ReadServicePeerFinish(r io.Reader) (ServicePeerFinish, error) {
	var f ServicePeerFinish
	if err := readJSONFrame(r, &f, 1024); err != nil {
		return f, err
	}
	return f, f.Validate()
}

func ReadServicePeerIntroduction(r io.Reader) (ServiceForwardingHeader, *ServicePeerFinish, error) {
	var header ServiceForwardingHeader
	payload, err := readFramePayload(r, MaxServiceHeaderBytes)
	if err != nil {
		return header, nil, err
	}
	var kind struct {
		Kind StreamKind `json:"kind"`
	}
	if err = json.Unmarshal(payload, &kind); err != nil {
		return header, nil, err
	}
	if kind.Kind == ServicePeerFinishStream {
		var finish ServicePeerFinish
		if err = decodeJSONPayload(payload, &finish); err != nil {
			return header, nil, err
		}
		return header, &finish, finish.Validate()
	}
	if err = decodeJSONPayload(payload, &header); err != nil {
		return header, nil, err
	}
	if header.Kind != ServiceForwardingStream || header.Peer == nil || header.Peer.Mode != ServicePeerVisitor {
		return header, nil, errors.New("tunnelv1: invalid peer introduction")
	}
	return header, nil, header.Validate()
}

// the marker opens the shared control stream without sending visitor bytes.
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
