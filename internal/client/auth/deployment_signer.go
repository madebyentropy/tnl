package auth

import "github.com/madebyentropy/tnl/internal/security/publisherproof"

// DeploymentSigner retains a validated signing operation, not serving permission.
// negative cleanup can still use it after the portable approval has expired.
type DeploymentSigner struct{ key publisherproof.PrivateKey }

func (*DeploymentSigner) String() string   { return "private deployment signer" }
func (*DeploymentSigner) GoString() string { return "private deployment signer" }

func (c DeploymentCredential) CaptureSigner() (*DeploymentSigner, error) {
	key, err := c.key()
	if err != nil {
		return nil, err
	}
	return &DeploymentSigner{key: key}, nil
}

func (s *DeploymentSigner) PublicKey() publisherproof.PublicKey {
	return s.key.Public().(publisherproof.PublicKey)
}

func (s *DeploymentSigner) Sign(message []byte) ([]byte, error) {
	return publisherproof.SignMessage(s.key, message)
}
