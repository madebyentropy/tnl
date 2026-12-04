package publisherproof

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"errors"
)

const (
	Algorithm         = "ML-DSA-65"
	PrivateKeySize    = 32
	PublicKeySize     = 1952
	SignatureSize     = 3309
	MaxAssertionBytes = 16384
)

// the typed ml-dsa operations are separate from the existing classical helpers.
// callers must switch credentials, contracts, and durable authority together;
// this package never chooses an algorithm by inspecting key or token bytes.

type Code string

const (
	KeyInvalid        Code = "key_invalid"
	AssertionInvalid  Code = "assertion_invalid"
	SignatureInvalid  Code = "signature_invalid"
	SigningFailed     Code = "signing_failed"
	RandomUnavailable Code = "random_unavailable"
)

type Error struct {
	Code  Code
	Cause error
}

func (e *Error) Error() string {
	if e.Code == SigningFailed {
		return "publisher proof signing is unavailable"
	}
	if e.Code == RandomUnavailable {
		return "publisher proof randomness is unavailable"
	}
	return "publisher proof is invalid"
}

func (e *Error) Unwrap() error { return errors.Join(ErrProof, e.Cause) }

// private keys are seeds, not expanded keys or classical key bytes. owners copy
// the seed at handoff and clear their copy when its credential is retired.
type PrivateKey []byte
type PublicKey []byte

func (PrivateKey) String() string   { return "publisher signing key" }
func (PrivateKey) GoString() string { return "publisher signing key" }

func NewPrivateKey(seed []byte) (PrivateKey, error) {
	if len(seed) != PrivateKeySize {
		return nil, &Error{Code: KeyInvalid}
	}
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed); err != nil {
		return nil, &Error{Code: KeyInvalid, Cause: err}
	}
	return PrivateKey(bytes.Clone(seed)), nil
}

func NewPublicKey(encoded []byte) (PublicKey, error) {
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), encoded); err != nil {
		return nil, &Error{Code: KeyInvalid, Cause: err}
	}
	return PublicKey(bytes.Clone(encoded)), nil
}

func GenerateKey() (PublicKey, PrivateKey, error) {
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, &Error{Code: SigningFailed, Cause: err}
	}
	return PublicKey(private.PublicKey().Bytes()), PrivateKey(private.Bytes()), nil
}

func (private PrivateKey) PublicKey() (PublicKey, error) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
	if err != nil {
		return nil, &Error{Code: KeyInvalid, Cause: err}
	}
	return PublicKey(key.PublicKey().Bytes()), nil
}

func sign(private PrivateKey, message []byte) ([]byte, error) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
	if err != nil {
		return nil, &Error{Code: KeyInvalid, Cause: err}
	}
	// deterministic signatures preserve run retry identity. assertions still
	// contain a fresh random jti, and each signing key has a random seed.
	signature, err := key.SignDeterministic(message, crypto.Hash(0))
	if err != nil {
		return nil, &Error{Code: SigningFailed, Cause: err}
	}
	return signature, nil
}

func verify(public PublicKey, message, signature []byte) error {
	if len(signature) != SignatureSize {
		return &Error{Code: SignatureInvalid}
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		return &Error{Code: KeyInvalid, Cause: err}
	}
	if err := mldsa.Verify(key, message, signature, nil); err != nil {
		return &Error{Code: SignatureInvalid, Cause: err}
	}
	return nil
}
