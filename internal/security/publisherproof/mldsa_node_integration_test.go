//go:build !js

package publisherproof_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil"
)

func TestIntegrationPostQuantumNodeSignatures(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("tnl Go/Node ML-DSA-65 interoperability\x00")
	signature, err := key.SignDeterministic(message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string][]byte{
		"privateKey": private, "publicKey": public, "message": message, "signature": signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "node", "testdata/mldsa-node.ts")
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("Node signature qualification: %v", err)
	}
	var result struct {
		Node      string `json:"node"`
		OpenSSL   string `json:"openssl"`
		PublicKey []byte `json:"publicKey"`
		Signature []byte `json:"signature"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(result.PublicKey, public) || len(result.Signature) != 3309 {
		t.Fatal("Node changed ML-DSA-65 key encoding or signature size")
	}
	if err := mldsa.Verify(key.PublicKey(), message, result.Signature, nil); err != nil {
		t.Fatalf("verify Node signature in Go: %v", err)
	}
	message[0] ^= 1
	if err := mldsa.Verify(key.PublicKey(), message, result.Signature, nil); err == nil {
		t.Fatal("Go accepted a signature for another message")
	}
	t.Logf("Go/Node ML-DSA-65 verified; Node=%s OpenSSL=%s signature_bytes=%d", result.Node, result.OpenSSL, len(result.Signature))
}
