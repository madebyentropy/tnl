package publisherproof

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMLDSAKeySeedBoundsOwnershipAndSafeOutput(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(public) != PublicKeySize || len(private) != PrivateKeySize {
		t.Fatal("incorrect key encoding")
	}
	imported, err := NewPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := imported.PublicKey()
	if err != nil || !bytes.Equal(derived, public) {
		t.Fatalf("imported public key = %v", err)
	}
	private[0] ^= 1
	after, err := imported.PublicKey()
	if err != nil || !bytes.Equal(after, public) {
		t.Fatal("private key import shares caller storage")
	}
	if got := fmt.Sprintf("%v %#v", imported, imported); got != "publisher signing key publisher signing key" {
		t.Fatal("incidental formatting reveals a private key")
	}
	for _, length := range []int{0, 31, 33, 64} {
		_, err := NewPrivateKey(make([]byte, length))
		var failure *Error
		if !errors.Is(err, ErrProof) || !errors.As(err, &failure) || failure.Code != KeyInvalid {
			t.Fatalf("key length %d = %v", length, err)
		}
	}
}

func TestMLDSAAssertionUsesPure65WithEmptyContext(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := private.Sign("client", "key", "grant", "https://control.example/token", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(signature) != SignatureSize {
		t.Fatal("incorrect signature encoding")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), signature, nil); err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), signature, &mldsa.Options{Context: "other"}); err == nil {
		t.Fatal("publisher proof has a nonempty context")
	}
}

func TestMLDSAKeySelectorRejectsClassicalAndUnapprovedHeaders(t *testing.T) {
	signature := base64.RawURLEncoding.EncodeToString(make([]byte, SignatureSize))
	valid := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-65","typ":"JWT","kid":"key"}`)) + ".e30." + signature
	if key, err := MLDSAKeyID(valid); err != nil || key != "key" {
		t.Fatal("key selection incorrectly requires trusted claims or a valid signature")
	}
	for _, header := range []string{
		`{"alg":"EdDSA","typ":"JWT","kid":"key"}`,
		`{"alg":"ML-DSA-44","typ":"JWT","kid":"key"}`,
		`{"alg":"ML-DSA-65","typ":"other","kid":"key"}`,
		`{"alg":"ML-DSA-65","typ":"JWT","kid":"key","crit":["other"]}`,
		`{"alg":"ML-DSA-65","typ":"JWT","kid":"key","kid":"other"}`,
	} {
		token := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30." + signature
		_, err := MLDSAKeyID(token)
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != AssertionInvalid {
			t.Fatalf("header accepted: %v", err)
		}
	}
}

func TestMLDSARotationAudienceBindsLargeExactKeyWithoutRepeatingIt(t *testing.T) {
	public, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	audience := public.RotationAudience("https://control.example/rotate", "next")
	if len(audience) > 256 || strings.Contains(audience, base64.RawURLEncoding.EncodeToString(public)) {
		t.Fatal("rotation repeats the large public key")
	}
	other := bytes.Clone(public)
	other[0] ^= 1
	if audience == PublicKey(other).RotationAudience("https://control.example/rotate", "next") ||
		audience == public.RotationAudience("https://control.example/rotate", "other") ||
		audience == public.RotationAudience("https://other.example/rotate", "next") {
		t.Fatal("rotation audience lost its replacement binding")
	}
}

func TestMLDSAPublicKeyImportBoundsAndOwnership(t *testing.T) {
	public, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	public[0] ^= 1
	if bytes.Equal(imported, public) {
		t.Fatal("public key import shares caller storage")
	}
	for _, length := range []int{0, 32, PublicKeySize - 1, PublicKeySize + 1, 2592} {
		_, err := NewPublicKey(make([]byte, length))
		var failure *Error
		if !errors.Is(err, ErrProof) || !errors.As(err, &failure) || failure.Code != KeyInvalid {
			t.Fatalf("public key length %d = %v", length, err)
		}
	}
}
