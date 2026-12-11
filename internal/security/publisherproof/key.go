package publisherproof

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"io"
)

const (
	Algorithm         = "ML-DSA-65"
	PrivateKeySize    = 32
	SeedSize          = PrivateKeySize
	PublicKeySize     = 1952
	SignatureSize     = 3309
	MaxAssertionBytes = 16384
)

// every key and proof in this package is ML-DSA-65. stored classical keys require
// explicit replacement; their bytes are never imported as a new algorithm.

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

func GenerateKey(source ...io.Reader) (PublicKey, PrivateKey, error) {
	random := io.Reader(rand.Reader)
	if len(source) > 1 {
		return nil, nil, &Error{Code: KeyInvalid}
	}
	if len(source) == 1 && source[0] != nil {
		random = source[0]
	}
	seed := make([]byte, PrivateKeySize)
	defer clear(seed)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, nil, &Error{Code: RandomUnavailable, Cause: err}
	}
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, nil, &Error{Code: SigningFailed, Cause: err}
	}
	return PublicKey(private.PublicKey().Bytes()), PrivateKey(private.Bytes()), nil
}

func (private PrivateKey) Public() crypto.PublicKey {
	public, err := private.PublicKey()
	if err != nil {
		return nil
	}
	return public
}

func (private PrivateKey) Seed() []byte { return bytes.Clone(private) }

func (private PrivateKey) Equal(other crypto.PrivateKey) bool {
	key, ok := other.(PrivateKey)
	return ok && bytes.Equal(private, key)
}

func (public PublicKey) Equal(other crypto.PublicKey) bool {
	key, ok := other.(PublicKey)
	return ok && bytes.Equal(public, key)
}

func NewKeyFromSeed(seed []byte) PrivateKey {
	key, err := NewPrivateKey(seed)
	if err != nil {
		panic("publisher signing seed must contain 32 bytes")
	}
	return key
}

// SignMessage and VerifyMessage sign an owner's domain-separated message. the
// caller owns that message's authority, scope, freshness, and replay checks.
func SignMessage(private PrivateKey, message []byte) ([]byte, error) {
	return sign(private, message)
}

func VerifyMessage(public PublicKey, message, signature []byte) bool {
	return verify(public, message, signature) == nil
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
