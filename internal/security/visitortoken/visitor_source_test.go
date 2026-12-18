package visitortoken

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func sourceProofFixture(t *testing.T) ([32]byte, tunnelv1.VisitorSourceProof, tunnelv1.VisitorSourceBinding, time.Time) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	master, err := ServiceVisitorSourceKey(bytes.Repeat([]byte{1}, 32), "srun_"+strings.Repeat("B", 22), 1)
	if err != nil {
		t.Fatal(err)
	}
	authority, child, err := IssueVisitorSourceAuthority(master, tunnelv1.VisitorSourceAuthority{ServiceID: "svc_" + strings.Repeat("A", 22), ServiceRunID: "srun_" + strings.Repeat("B", 22), RunNumber: 1, EndpointRevision: 4,
		IngressID: "ingress", IngressRunID: "ir_" + strings.Repeat("D", 22), IngressLeaseRevision: 2, VisitorPolicyRevision: 3, ValidUntil: now.Add(PolicyLifetime).Unix()}, now)
	if err != nil {
		t.Fatal(err)
	}
	binding := tunnelv1.VisitorSourceBinding{ServiceID: "svc_" + strings.Repeat("A", 22), ServiceRunID: "srun_" + strings.Repeat("B", 22), RunNumber: 1, VisitorConnectionID: "vc_" + strings.Repeat("C", 22),
		Source: netip.MustParseAddrPort("192.0.2.1:3000"), Destination: netip.MustParseAddrPort("203.0.113.1:443")}
	proof, err := SignVisitorSource(child, authority, 1, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	return master, proof, binding, now
}

func TestServicePeerBootstrapIsScopedAndPurposeSeparated(t *testing.T) {
	master, proof, binding, now := sourceProofFixture(t)
	authority := proof.Authority
	header := tunnelv1.ServiceForwardingHeader{
		ServiceStreamHeader: tunnelv1.ServiceStreamHeader{ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerCarrierStream,
			ServiceID: binding.ServiceID, ServiceRunID: binding.ServiceRunID, RunNumber: binding.RunNumber,
			PublicService:         &tunnelv1.PublicServiceAdmission{IngressID: authority.IngressID, IngressRunID: authority.IngressRunID, IngressLeaseRevision: authority.IngressLeaseRevision},
			PublisherConnectionID: "pc_" + strings.Repeat("P", 22), ConnectionAssignmentRevision: 1, ExpiresAt: now.Add(time.Second)},
		ConnectionSlot: 0, RelayServiceID: "relay-a", RelayID: "relay-process-a", RelayRunID: "rr_" + strings.Repeat("R", 22), RelayLeaseRevision: 1, ServingUntil: now.Add(time.Second),
		Peer: &tunnelv1.ServicePeerOffer{ServerName: "app.example.com", Mode: tunnelv1.ServicePeerCarrier, PeerID: "ipp_" + strings.Repeat("I", 22), Revision: 1, Authority: &authority, DeliveryKey: bytes.Repeat([]byte{6}, 32)},
	}
	bootstrap, err := SignServicePeer(visitorSourceChildKey(master, authority), header, [32]byte{8})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyServicePeer(master, header, bootstrap, now); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*tunnelv1.ServiceForwardingHeader){
		"peer":          func(h *tunnelv1.ServiceForwardingHeader) { h.Peer.PeerID = "ipp_" + strings.Repeat("J", 22) },
		"revision":      func(h *tunnelv1.ServiceForwardingHeader) { h.Peer.Revision++ },
		"delivery key":  func(h *tunnelv1.ServiceForwardingHeader) { h.Peer.DeliveryKey = bytes.Repeat([]byte{7}, 32) },
		"slot":          func(h *tunnelv1.ServiceForwardingHeader) { h.ConnectionSlot = 1 },
		"assignment":    func(h *tunnelv1.ServiceForwardingHeader) { h.ConnectionAssignmentRevision++ },
		"connection":    func(h *tunnelv1.ServiceForwardingHeader) { h.PublisherConnectionID = "pc_" + strings.Repeat("Q", 22) },
		"relay service": func(h *tunnelv1.ServiceForwardingHeader) { h.RelayServiceID = "relay-b" },
		"relay process": func(h *tunnelv1.ServiceForwardingHeader) { h.RelayID = "relay-process-b" },
		"relay run":     func(h *tunnelv1.ServiceForwardingHeader) { h.RelayRunID = "rr_" + strings.Repeat("S", 22) },
		"relay lease":   func(h *tunnelv1.ServiceForwardingHeader) { h.RelayLeaseRevision++ },
		"hostname":      func(h *tunnelv1.ServiceForwardingHeader) { h.Peer.ServerName = "other.example.com" },
		"mode": func(h *tunnelv1.ServiceForwardingHeader) {
			h.Peer.Mode, h.Peer.DeliveryKey = tunnelv1.ServicePeerRenew, nil
		},
		"direct":       func(h *tunnelv1.ServiceForwardingHeader) { h.Peer.Direct = !h.Peer.Direct },
		"expiry":       func(h *tunnelv1.ServiceForwardingHeader) { h.ExpiresAt = h.ExpiresAt.Add(time.Second) },
		"relay expiry": func(h *tunnelv1.ServiceForwardingHeader) { h.ServingUntil = h.ServingUntil.Add(time.Second) },
		"ingress": func(h *tunnelv1.ServiceForwardingHeader) {
			ingress := *h.PublicService
			ingress.IngressID = "other"
			h.PublicService = &ingress
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := header
			offer := *header.Peer
			changed.Peer = &offer
			change(&changed)
			if err := VerifyServicePeer(master, changed, bootstrap, now); !errors.Is(err, ErrVisitorSource) {
				t.Fatal("accepted rebound bootstrap", err)
			}
		})
	}
	changed := bootstrap
	changed.Key = bytes.Repeat([]byte{9}, 32)
	if err := VerifyServicePeer(master, header, changed, now); !errors.Is(err, ErrVisitorSource) {
		t.Fatal("accepted different packet key", err)
	}
	changed = bootstrap
	changed.Proof = proof.MAC
	if err := VerifyServicePeer(master, header, changed, now); !errors.Is(err, ErrVisitorSource) {
		t.Fatal("visitor proof authorized peer bootstrap", err)
	}
	if err := VerifyServicePeer(master, header, bootstrap, time.Unix(authority.ValidUntil, 0)); !errors.Is(err, ErrVisitorSource) {
		t.Fatal("accepted expired delegation", err)
	}
	for _, invalid := range [][]byte{nil, make([]byte, 32), bytes.Repeat([]byte{6}, 31), bytes.Repeat([]byte{6}, 33)} {
		header.Peer.DeliveryKey = invalid
		if _, err := SignServicePeer(visitorSourceChildKey(master, authority), header, [32]byte{8}); !errors.Is(err, ErrVisitorSource) {
			t.Fatal("signed carrier without a valid delivery key", err)
		}
	}
}

func TestVisitorSourceProofBindsRunProcessSequenceAndTrustedEndpoints(t *testing.T) {
	master, proof, binding, now := sourceProofFixture(t)
	if err := VerifyVisitorSource(master, proof, binding, 3, now); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*tunnelv1.VisitorSourceProof, *tunnelv1.VisitorSourceBinding){
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.Source = netip.MustParseAddrPort("198.51.100.1:3000")
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.Source = netip.MustParseAddrPort("192.0.2.1:3001")
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.Destination = netip.MustParseAddrPort("203.0.113.2:443")
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.Destination = netip.MustParseAddrPort("203.0.113.1:25443")
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.VisitorConnectionID = "vc_" + strings.Repeat("G", 22)
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.ServiceID = "svc_" + strings.Repeat("E", 22)
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) {
			b.ServiceRunID = "srun_" + strings.Repeat("F", 22)
		},
		func(_ *tunnelv1.VisitorSourceProof, b *tunnelv1.VisitorSourceBinding) { b.RunNumber++ },
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) { p.Sequence++ },
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) { p.ObservedAt++ },
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) {
			p.Authority.IngressID = "other-ingress"
		},
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) {
			p.Authority.IngressRunID = "ir_" + strings.Repeat("H", 22)
		},
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) {
			p.Authority.IngressLeaseRevision++
		},
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) { p.Authority.ValidUntil++ },
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) { p.Authority.EndpointRevision++ },
		func(p *tunnelv1.VisitorSourceProof, _ *tunnelv1.VisitorSourceBinding) {
			p.Authority.VisitorPolicyRevision--
		},
	} {
		changed, endpoints := proof, binding
		mutate(&changed, &endpoints)
		if err := VerifyVisitorSource(master, changed, endpoints, 3, now); !errors.Is(err, ErrVisitorSource) {
			t.Fatal("rewritten forwarding facts were accepted", err)
		}
	}
}

func TestVisitorSourceDelegationCannotExtendAuthorityOrBecomeAMaster(t *testing.T) {
	master, proof, binding, now := sourceProofFixture(t)
	// a receiver's earlier authority-time estimate is not a shared-clock
	// not-before bound. expiry remains fixed at the actual delegation deadline.
	for _, at := range []time.Time{now.Add(PolicyLifetime), now.Add(time.Minute)} {
		if err := VerifyVisitorSource(master, proof, binding, 3, at); !errors.Is(err, ErrVisitorSource) {
			t.Fatal("proof escaped its original delegation deadline", err)
		}
	}
	if err := VerifyVisitorSource(master, proof, binding, 4, now); err != nil {
		t.Fatal("a newer access policy invalidated still-current source evidence", err)
	}
	for _, revision := range []int64{0, 2} {
		if err := VerifyVisitorSource(master, proof, binding, revision, now); !errors.Is(err, ErrVisitorSource) {
			t.Fatal("source proof outran installed access policy", err)
		}
	}
	child := visitorSourceChildKey(master, proof.Authority)
	forged := proof.Authority
	forged.IngressRunID = "ir_" + strings.Repeat("H", 22)
	authority, wrongChild, err := IssueVisitorSourceAuthority(child, forged, now)
	if err != nil {
		t.Fatal(err)
	}
	forgedProof, err := SignVisitorSource(wrongChild, authority, 2, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyVisitorSource(master, forgedProof, binding, 3, now); !errors.Is(err, ErrVisitorSource) {
		t.Fatal("delegated ingress key minted another process's authority", err)
	}
	if _, err := SignVisitorSource(child, proof.Authority, 2, binding, now.Add(PolicyLifetime)); !errors.Is(err, ErrVisitorSource) {
		t.Fatal("expired ingress delegation minted new evidence", err)
	}
}

func TestVisitorSourceKeysArePurposeAndRunBound(t *testing.T) {
	digest := bytes.Repeat([]byte{1}, 32)
	first, err := ServiceVisitorSourceKey(digest, "srun_"+strings.Repeat("B", 22), 1)
	if err != nil {
		t.Fatal(err)
	}
	otherRun, _ := ServiceVisitorSourceKey(digest, "srun_"+strings.Repeat("F", 22), 1)
	otherNumber, _ := ServiceVisitorSourceKey(digest, "srun_"+strings.Repeat("B", 22), 2)
	otherSecret, _ := ServiceVisitorSourceKey(bytes.Repeat([]byte{2}, 32), "srun_"+strings.Repeat("B", 22), 1)
	if first == otherRun || first == otherNumber || first == otherSecret || bytes.Equal(first[:], digest) {
		t.Fatal("source key derivation lost its purpose or run boundary")
	}
	if _, err := ServiceVisitorSourceKey(nil, "srun_"+strings.Repeat("B", 22), 1); !errors.Is(err, ErrVisitorSource) {
		t.Fatal("missing run secret produced a source key", err)
	}
}
