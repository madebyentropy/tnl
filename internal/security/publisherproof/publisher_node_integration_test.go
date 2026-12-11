//go:build !js

package publisherproof_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	json "encoding/json/v2"
	"os/exec"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
)

func TestIntegrationPostQuantumNodePublisherProofs(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	private, err := publisherproof.NewPrivateKey(key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	public, err := publisherproof.NewPublicKey(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	const audience = "https://control.example/token"
	token, err := private.Sign("client", "key", "grant", audience, now)
	if err != nil {
		t.Fatal(err)
	}
	run, err := private.SignRun("svc_fixture", "retry_fixture")
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(struct {
		PrivateKey []byte `json:"privateKey"`
		PublicKey  []byte `json:"publicKey"`
		Token      string `json:"token"`
		RunProof   string `json:"runProof"`
	}{privateDER, publicDER, token, run})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "node", "testdata/publisher-node.ts")
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("Node publisher proof interoperability: %v", err)
	}
	var result struct {
		Token    string `json:"token"`
		RunProof string `json:"runProof"`
	}
	if err := json.Unmarshal(output, &result, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	if _, err := public.Verify(result.Token, "client", "key", "grant", audience, now); err != nil {
		t.Fatalf("verify Node publisher assertion in Go: %v", err)
	}
	if _, err := public.VerifyRun(result.RunProof, "svc_fixture", "retry_fixture"); err != nil {
		t.Fatalf("verify Node publisher run proof in Go: %v", err)
	}
	t.Log("Go and Node verified publisher assertions and run proofs in both directions")
}
