package publisherproof

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"testing"
)

// this runtime proof is also executed in Go/WASM before migrating proof formats.
func TestMLDSA65Runtime(t *testing.T) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{1}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("tnl ML-DSA-65 runtime qualification")
	signature, err := key.SignDeterministic(message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != 3309 {
		t.Fatalf("ML-DSA-65 signature bytes = %d", len(signature))
	}
	if err := mldsa.Verify(key.PublicKey(), message, signature, nil); err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	if err := mldsa.Verify(key.PublicKey(), message, signature, nil); err == nil {
		t.Fatal("accepted a modified signature")
	}
}
