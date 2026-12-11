package publisherproof

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCredentialEntryPointsRejectClassicalProofs(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	const audience = "https://control.example/v1/publisher-token"
	message := encode(header{"EdDSA", "JWT", "key"}) + "." + encode(claims{
		"client", "client", audience,
		base64.RawURLEncoding.EncodeToString(make([]byte, 24)), "grant",
		now.Unix(), now.Add(time.Minute).Unix(),
	})
	classical := message + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, []byte(message)))
	if _, err := KeyID(classical); !errors.Is(err, ErrProof) {
		t.Fatal("classical assertion reached key selection", err)
	}
	if _, err := Verify(classical, "client", "key", "grant", audience, public, now); !errors.Is(err, ErrProof) {
		t.Fatal("classical assertion was accepted", err)
	}
	if _, err := Sign("client", "key", "grant", audience, private, now); !errors.Is(err, ErrProof) {
		t.Fatal("classical private key was imported as ML-DSA", err)
	}
	run := base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, runMessage("service", "retry")))
	if _, err := VerifyRun(public, run, "service", "retry"); !errors.Is(err, ErrProof) {
		t.Fatal("classical run proof was accepted", err)
	}
	if _, err := SignRun(private, "service", "retry"); !errors.Is(err, ErrProof) {
		t.Fatal("classical run key was imported as ML-DSA", err)
	}
}

func TestCredentialEntryPointsUseMLDSA(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	const audience = "https://control.example/v1/publisher-token"
	token, err := Sign("client", "key", "grant", audience, private, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := public.Verify(token, "client", "key", "grant", audience, now); err != nil {
		t.Fatal("credential entry point did not use the ML-DSA wire format", err)
	}
	if !public.Equal(private.Public()) || !private.Equal(NewKeyFromSeed(private.Seed())) {
		t.Fatal("credential key changed across seed or public-key handoff")
	}
	run, err := SignRun(private, "service", "retry")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := public.VerifyRun(run, "service", "retry"); err != nil {
		t.Fatal("run entry point did not use the ML-DSA wire format", err)
	}
	if strings.Contains(fmt.Sprintf("%v %#v", private, private), fmt.Sprint([]byte(private))) {
		t.Fatal("private signing seed was exposed in diagnostic formatting")
	}
}

type failedKeyRandomness struct{ cause error }

func (r failedKeyRandomness) Read([]byte) (int, error) { return 0, r.cause }

func TestCredentialKeyGenerationPreservesRandomnessFailure(t *testing.T) {
	cause := errors.New("random source unavailable")
	public, private, err := GenerateKey(failedKeyRandomness{cause})
	var classified *Error
	if public != nil || private != nil || !errors.Is(err, cause) ||
		!errors.As(err, &classified) || classified.Code != RandomUnavailable {
		t.Fatal("failed randomness produced a key or lost its cause", err)
	}
}
