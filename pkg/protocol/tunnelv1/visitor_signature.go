package tunnelv1

import (
	"crypto/ed25519"
	"encoding/base64"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// signing algorithms follow the authenticated subject, never the supplied key
// length. registered credentials use the publisher's ML-DSA-65 signing key.
func (s VisitorSubject) SignatureSize() int {
	switch s.Kind {
	case VisitorRegisteredKey:
		return publisherproof.SignatureSize
	case VisitorHumanDevice, VisitorWorkloadSession:
		return ed25519.SignatureSize
	default:
		return 0
	}
}

func (s VisitorSubject) ValidSigningPublicKey(public []byte) bool {
	switch s.Kind {
	case VisitorRegisteredKey:
		_, err := publisherproof.NewPublicKey(public)
		return err == nil
	case VisitorHumanDevice, VisitorWorkloadSession:
		return len(public) == ed25519.PublicKeySize
	default:
		return false
	}
}

func (s VisitorSubject) VerifySignature(public, message, signature []byte) bool {
	if !s.ValidSigningPublicKey(public) || len(signature) != s.SignatureSize() {
		return false
	}
	switch s.Kind {
	case VisitorRegisteredKey:
		return publisherproof.VerifyMessage(publisherproof.PublicKey(public), message, signature)
	case VisitorHumanDevice, VisitorWorkloadSession:
		return ed25519.Verify(ed25519.PublicKey(public), message, signature)
	default:
		return false
	}
}

func validConnectorSignatureSize(size int) bool {
	return size == ed25519.SignatureSize || size == publisherproof.SignatureSize
}

// ParseConnectorSignature checks canonical encoding and the wire bound only.
// the authenticated subject must still select and verify the signature.
func ParseConnectorSignature(value string) ([]byte, error) {
	if len(value) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) &&
		len(value) != base64.RawURLEncoding.EncodedLen(publisherproof.SignatureSize) {
		return nil, ErrInvalidVisitorSubject
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || !validConnectorSignatureSize(len(signature)) || base64.RawURLEncoding.EncodeToString(signature) != value {
		return nil, ErrInvalidVisitorSubject
	}
	return signature, nil
}
