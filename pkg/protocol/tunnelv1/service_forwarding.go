package tunnelv1

import (
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

// service forwarding includes up to three configured 256-byte process IDs,
// each of which may expand sixfold in JSON, plus fixed opaque IDs and metadata.
const MaxServiceHeaderBytes = 8 << 10

// MaxServicePeerReserveBatchIDs bounds one reservation command, not a carrier's
// visitor capacity. every command must also fit within MaxServiceHeaderBytes.
const MaxServicePeerReserveBatchIDs = 128

// ServiceStreamHeader is trusted public service ingress state forwarded through a relay.
// it has no connector visitor identity: the publisher authenticates application TLS
// before target access. connector visitors use the separate inner peer protocol.
type ServiceStreamHeader struct {
	TraceContext                 TraceContext            `json:"trace_context,omitzero"`
	ProtocolVersion              uint32                  `json:"protocol_version"`
	Kind                         StreamKind              `json:"kind"`
	ServiceID                    string                  `json:"service_id"`
	ServiceRunID                 string                  `json:"service_run_id"`
	PublicService                *PublicServiceAdmission `json:"public_service,omitempty"`
	SourceIP                     string                  `json:"source_ip"`
	RunNumber                    uint64                  `json:"run_number"`
	VisitorConnectionID          string                  `json:"visitor_connection_id"`
	PublisherConnectionID        string                  `json:"publisher_connection_id"`
	ConnectionAssignmentRevision uint64                  `json:"connection_assignment_revision"`
	ExpiresAt                    time.Time               `json:"expires_at"`
}

type PublicServiceAdmission struct {
	IngressID            string `json:"ingress_id"`
	IngressRunID         string `json:"ingress_run_id"`
	IngressLeaseRevision uint64 `json:"ingress_lease_revision"`
	DestinationPort      uint16 `json:"destination_port"`
}

func (a PublicServiceAdmission) valid() bool {
	return validIdentifier(a.IngressID) && opaqueid.Valid(a.IngressRunID, opaqueid.IngressRunPrefix) && a.IngressLeaseRevision > 0 && (a.DestinationPort == 443 || a.DestinationPort >= 1024)
}

func (h ServiceStreamHeader) validate() error {
	if err := h.TraceContext.Validate(); err != nil {
		return err
	}
	if h.Kind == ServicePeerCarrierStream {
		if h.ProtocolVersion != Version || !opaqueid.Valid(h.ServiceID, opaqueid.ServicePrefix) || !opaqueid.Valid(h.ServiceRunID, opaqueid.ServiceRunPrefix) ||
			h.RunNumber == 0 || !opaqueid.Valid(h.PublisherConnectionID, opaqueid.PublisherConnectionPrefix) || h.ConnectionAssignmentRevision == 0 ||
			h.ExpiresAt.IsZero() || h.PublicService == nil || !validIdentifier(h.PublicService.IngressID) ||
			!opaqueid.Valid(h.PublicService.IngressRunID, opaqueid.IngressRunPrefix) || h.PublicService.IngressLeaseRevision == 0 ||
			h.PublicService.DestinationPort != 0 || h.SourceIP != "" {
			return errors.New("tunnelv1: invalid service peer carrier")
		}
		return nil
	}
	if h.ProtocolVersion != Version || h.Kind != ServiceForwardingStream ||
		!opaqueid.Valid(h.ServiceID, opaqueid.ServicePrefix) ||
		!opaqueid.Valid(h.ServiceRunID, opaqueid.ServiceRunPrefix) || h.RunNumber == 0 ||
		!validPrivateSourceIP(h.SourceIP) ||
		!opaqueid.Valid(h.VisitorConnectionID, opaqueid.VisitorConnectionPrefix) ||
		!opaqueid.Valid(h.PublisherConnectionID, opaqueid.PublisherConnectionPrefix) ||
		h.ConnectionAssignmentRevision == 0 || h.ExpiresAt.IsZero() || h.PublicService == nil || !h.PublicService.valid() {
		return errors.New("tunnelv1: invalid public service stream header")
	}
	return nil
}

func validPrivateSourceIP(value string) bool {
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.IsValid() && addr.Zone() == "" && addr.String() == value
}

// ServiceForwardingHeader carries the current relay lease and service run
// admission. it never accepts a connector admission.
type ServiceForwardingHeader struct {
	ServiceStreamHeader
	Peer               *ServicePeerOffer   `json:"peer,omitempty"`
	NetworkPath        *ServiceNetworkPath `json:"network_path,omitempty"`
	ConnectionSlot     uint8               `json:"connection_slot"`
	RelayServiceID     string              `json:"relay_service_id"`
	RelayID            string              `json:"relay_id"`
	RelayRunID         string              `json:"relay_run_id"`
	RelayLeaseRevision uint64              `json:"relay_lease_revision"`
	ServingUntil       time.Time           `json:"serving_until"`
}

func (h ServiceForwardingHeader) Validate() error {
	if err := h.ServiceStreamHeader.validate(); err != nil {
		return err
	}
	if h.Peer != nil {
		if k := h.Peer.DeliveryKey; k != nil && (h.Peer.Mode != ServicePeerCarrier || len(k) != 32 || [32]byte(k) == [32]byte{}) {
			return errors.New("tunnelv1: invalid carrier delivery key")
		}
		if h.Peer.Mode != ServicePeerReserveBatch && h.Peer.VisitorConnectionIDs != nil {
			return errors.New("tunnelv1: visitor batch requires a batch reservation")
		}
		hostname, err := naming.CanonicalizeHostname(h.Peer.ServerName)
		if err != nil || hostname != h.Peer.ServerName {
			return errors.New("tunnelv1: invalid service peer hostname")
		}
		if h.Peer.Mode != "" {
			if !opaqueid.Valid(h.Peer.PeerID, IngressPeerPrefix) {
				return errors.New("tunnelv1: invalid service peer identity")
			}
			if h.Kind == ServicePeerCarrierStream {
				p := h.Peer
				if p.Revision == 0 || p.Authority == nil || !p.Authority.ValidBinding() || len(p.Authority.MAC) != 32 ||
					p.Authority.ServiceID != h.ServiceID || p.Authority.ServiceRunID != h.ServiceRunID || p.Authority.RunNumber != h.RunNumber ||
					p.Authority.IngressID != h.PublicService.IngressID || p.Authority.IngressRunID != h.PublicService.IngressRunID ||
					p.Authority.IngressLeaseRevision != h.PublicService.IngressLeaseRevision {
					return errors.New("tunnelv1: invalid service peer delegation")
				}
				switch p.Mode {
				case ServicePeerCarrier, ServicePeerRenew:
					if h.VisitorConnectionID != "" {
						return errors.New("tunnelv1: carrier borrowed a visitor identity")
					}
				case ServicePeerReserve, ServicePeerRelease:
					if !opaqueid.Valid(h.VisitorConnectionID, opaqueid.VisitorConnectionPrefix) {
						return errors.New("tunnelv1: invalid carrier reservation")
					}
				case ServicePeerReserveBatch:
					if h.VisitorConnectionID != "" || len(p.VisitorConnectionIDs) == 0 || len(p.VisitorConnectionIDs) > MaxServicePeerReserveBatchIDs {
						return errors.New("tunnelv1: invalid carrier reservation batch")
					}
					seen := make(map[string]struct{}, len(p.VisitorConnectionIDs))
					for _, id := range p.VisitorConnectionIDs {
						if !opaqueid.Valid(id, opaqueid.VisitorConnectionPrefix) {
							return errors.New("tunnelv1: invalid carrier reservation batch visitor")
						}
						if _, duplicate := seen[id]; duplicate {
							return errors.New("tunnelv1: duplicate carrier reservation batch visitor")
						}
						seen[id] = struct{}{}
					}
				default:
					return errors.New("tunnelv1: invalid carrier operation")
				}
			} else if h.Peer.Mode != ServicePeerVisitor || h.Peer.Authority != nil || h.Peer.Revision != 0 {
				return errors.New("tunnelv1: invalid peer visitor")
			}
		}
	}
	if h.Kind == ServicePeerCarrierStream && (h.Peer == nil || h.Peer.Mode == "") {
		return errors.New("tunnelv1: missing carrier operation")
	}
	if h.ConnectionSlot > 1 || !validIdentifier(h.RelayServiceID) || !validIdentifier(h.RelayID) ||
		!opaqueid.Valid(h.RelayRunID, opaqueid.RelayRunPrefix) || h.RelayLeaseRevision == 0 || h.ServingUntil.IsZero() {
		return errors.New("tunnelv1: invalid public service forwarding header")
	}
	return nil
}

func WriteServiceForwardingHeader(w io.Writer, h ServiceForwardingHeader) error {
	if err := h.Validate(); err != nil {
		return err
	}
	return writeJSONFrame(w, h, MaxServiceHeaderBytes)
}

func ReadServiceForwardingHeader(r io.Reader) (ServiceForwardingHeader, error) {
	var h ServiceForwardingHeader
	if err := readJSONFrame(r, &h, MaxServiceHeaderBytes); err != nil {
		return ServiceForwardingHeader{}, err
	}
	if err := h.Validate(); err != nil {
		return ServiceForwardingHeader{}, err
	}
	return h, nil
}
