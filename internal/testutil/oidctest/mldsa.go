package oidctest

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
)

type MLDSASigner struct{ key *mldsa.PrivateKey }

func NewMLDSASigner(t *testing.T) *MLDSASigner {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return &MLDSASigner{key: key}
}

func (s *MLDSASigner) JWK(kid string) map[string]string {
	return map[string]string{
		"alg": "ML-DSA-65", "kid": kid, "kty": "AKP",
		"pub": base64.RawURLEncoding.EncodeToString(s.key.PublicKey().Bytes()), "use": "sig",
	}
}

func (s *MLDSASigner) Token(t *testing.T, kid string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "ML-DSA-65", "kid": kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature, err := s.key.Sign(rand.Reader, []byte(message), nil)
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}
