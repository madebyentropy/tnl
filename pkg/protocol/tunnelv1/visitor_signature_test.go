package tunnelv1

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestRegisteredPublisherSignatureRequiresMLDSAWithoutClassicalFallback(t *testing.T) {
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	subject := VisitorSubject{Kind: VisitorRegisteredKey, GrantID: testOpaqueID("pgrant_"), KeyID: testOpaqueID("pkey_")}
	message := []byte("tnl registered-key connector proof")
	signature, err := publisherproof.SignMessage(private, message)
	if err != nil {
		t.Fatal(err)
	}
	if !subject.ValidSigningPublicKey(public) || !subject.VerifySignature(public, message, signature) {
		t.Fatal("registered ML-DSA proof rejected")
	}
	classical, old, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if subject.ValidSigningPublicKey(classical) || subject.VerifySignature(classical, message, ed25519.Sign(old, message)) ||
		subject.VerifySignature(public, message, ed25519.Sign(old, message)) {
		t.Fatal("registered publisher proof fell back to classical authentication")
	}
	for _, kind := range []string{VisitorHumanDevice, VisitorWorkloadSession} {
		other := VisitorSubject{Kind: kind}
		if other.ValidSigningPublicKey(public) || other.VerifySignature(public, message, signature) {
			t.Fatal("publisher proof changed its authenticated subject's algorithm")
		}
		if !other.VerifySignature(classical, message, ed25519.Sign(old, message)) {
			t.Fatal("publisher cutover changed a separate visitor key contract")
		}
	}
	for _, bad := range []string{
		base64.RawURLEncoding.EncodeToString(signature) + "=",
		base64.RawURLEncoding.EncodeToString(signature) + "\n",
		base64.RawURLEncoding.EncodeToString(signature[:len(signature)-1]),
	} {
		if _, err := ParseConnectorSignature(bad); err == nil {
			t.Fatal("noncanonical or truncated connector signature accepted")
		}
	}
}

func TestRegisteredPublisherProofsFitBoundedConnectorFrames(t *testing.T) {
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	entry := peerOpeningFixture()
	entry.Subject = VisitorSubject{Kind: VisitorRegisteredKey, GrantID: testOpaqueID("pgrant_"), KeyID: testOpaqueID("pkey_")}
	entry.Permission = ConnectorVisitorPermission{
		Token: strings.Repeat("t", 2048), PublicKey: base64.RawURLEncoding.EncodeToString(public),
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, publisherproof.SignatureSize)),
	}
	message, err := ConnectorPeerProofMessage(entry, nil)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := publisherproof.SignMessage(private, message)
	if err != nil {
		t.Fatal(err)
	}
	entry.Permission.Signature = base64.RawURLEncoding.EncodeToString(signature)
	var wire bytes.Buffer
	if err := WriteConnectorPeerVisitorEntry(&wire, entry); err != nil || wire.Len() > MaxHeaderBytes+4 {
		t.Fatal("ML-DSA opening exceeded its frame bound", err)
	}
	got, err := ReadConnectorPeerVisitorEntry(&wire)
	if err != nil || got.Permission != entry.Permission || got.Subject != entry.Subject {
		t.Fatal("ML-DSA opening lost its subject or proof", err)
	}
	update := ConnectorPermissionUpdate{VisitorConnectionID: entry.VisitorConnectionID, UpdateNumber: 1, DeliveryGeneration: entry.DeliveryGeneration, Permission: entry.Permission}
	if err := WriteConnectorPermissionUpdate(&wire, update); err != nil || wire.Len() > MaxConnectorPermissionBytes+4 {
		t.Fatal("ML-DSA renewal exceeded its frame bound", err)
	}
	renewed, err := ReadConnectorPermissionUpdate(&wire)
	if err != nil || renewed != update {
		t.Fatal("ML-DSA renewal lost its proof", err)
	}
	leg := ConnectorPairLegProof{PairID: entry.PairID, DeliveryGeneration: 1,
		ServiceID: entry.ServiceID, ServiceRunID: entry.ServiceRunID, RunNumber: 1,
		PublisherIdentityID: testOpaqueID("pub_"), ConnectionSlot: 0, PublisherConnectionID: testOpaqueID("pc_"),
		AssignmentRevision: 1, RelayServiceID: "relay", RelayID: "relay-process", RelayRunID: "run",
		RelayLeaseRevision: 1, RequestedAt: time.Unix(1800000000, 0).UTC(), Nonce: bytes.Repeat([]byte{1}, 32)}
	legMessage, err := leg.Message()
	if err != nil {
		t.Fatal(err)
	}
	leg.Signature, err = publisherproof.SignMessage(private, legMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leg.RelayClaimMessage(netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Fatal("relay could not attest an ML-DSA connector proof", err)
	}
	if err := WriteConnectorPairLegProof(&wire, leg); err != nil || wire.Len() > MaxConnectorPairLegProofBytes+4 {
		t.Fatal("ML-DSA leg claim exceeded its frame bound", err)
	}
	claimed, err := ReadConnectorPairLegProof(&wire)
	if err != nil || !entry.Subject.VerifySignature(public, legMessage, claimed.Signature) {
		t.Fatal("ML-DSA leg claim lost its signed scope", err)
	}
}
