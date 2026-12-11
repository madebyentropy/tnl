package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestDeploymentCapturedSignerSurvivesApprovalExpiryWithoutRevalidation(t *testing.T) {
	credential := deploymentFixture(t)
	captured, err := credential.CaptureSigner()
	if err != nil {
		t.Fatal(err)
	}
	public := captured.PublicKey()
	credential.Approval.ExpiresAt = time.Now().Add(-time.Second)
	message := []byte("negative connector cleanup")
	if _, err := credential.Sign(message); !errors.Is(err, ErrDeploymentCredential) {
		t.Fatal("ordinary signing stopped checking the current approval", err)
	}
	if _, err := credential.CaptureSigner(); !errors.Is(err, ErrDeploymentCredential) {
		t.Fatal("an expired approval captured another signer", err)
	}
	signature, err := captured.Sign(message)
	if err != nil || !publisherproof.VerifyMessage(public, message, signature) {
		t.Fatal("the original captured signing operation depended on current approval", err)
	}
	public[0] ^= 1
	signature, err = captured.Sign(message)
	if err != nil || !publisherproof.VerifyMessage(captured.PublicKey(), message, signature) {
		t.Fatal("the public key exposed the captured private key's backing bytes", err)
	}
}
