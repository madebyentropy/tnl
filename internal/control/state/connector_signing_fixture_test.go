package state

import (
	"crypto/ed25519"
	"testing"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// fixtures retain their actual subject's key type. production verification
// selects its algorithm from authenticated authority, not this test helper.
func signConnectorTestProof(t *testing.T, key any, message []byte) []byte {
	t.Helper()
	switch key := key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(key, message)
	case publisherproof.PrivateKey:
		signature, err := publisherproof.SignMessage(key, message)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	default:
		t.Fatal("fixture has no connector signing key")
		return nil
	}
}
