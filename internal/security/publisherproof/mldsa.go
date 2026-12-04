package publisherproof

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	json "encoding/json/v2"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxMLDSAHeaderBytes = 1024
	maxMLDSAClaimsBytes = 8192
)

// sign binds the selected grant in the signed claims as well as in the exchange.
func (private PrivateKey) Sign(clientID, keyID, grantID, audience string, now time.Time) (string, error) {
	if !mldsaFields(clientID, keyID, grantID, audience) || len(keyID) > 256 || now.Unix() <= 0 {
		return "", &Error{Code: AssertionInvalid}
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", &Error{Code: RandomUnavailable, Cause: err}
	}
	hb, err := json.Marshal(header{Algorithm, "JWT", keyID})
	if err != nil || len(hb) > maxMLDSAHeaderBytes {
		return "", &Error{Code: AssertionInvalid}
	}
	cb, err := json.Marshal(claims{clientID, clientID, audience, base64.RawURLEncoding.EncodeToString(nonce[:]), grantID, now.Unix(), now.Add(AssertionLifetime).Unix()})
	if err != nil || len(cb) > maxMLDSAClaimsBytes {
		return "", &Error{Code: AssertionInvalid}
	}
	message := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	if len(message)+1+base64.RawURLEncoding.EncodedLen(SignatureSize) > MaxAssertionBytes {
		return "", &Error{Code: AssertionInvalid}
	}
	signature, err := sign(private, []byte(message))
	if err != nil {
		return "", err
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func mldsaFields(values ...string) bool {
	for _, v := range values {
		if v == "" || len(v) > 2048 || !utf8.ValidString(v) || strings.ContainsAny(v, "\x00\r\n") {
			return false
		}
	}
	return true
}

func decodeMLDSAPart(encoded string, maxBytes int) ([]byte, error) {
	if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(maxBytes) || strings.ContainsAny(encoded, "\r\n") {
		return nil, &Error{Code: AssertionInvalid}
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) > maxBytes {
		return nil, &Error{Code: AssertionInvalid}
	}
	return decoded, nil
}

func parseMLDSAHeader(encoded string) (header, error) {
	b, err := decodeMLDSAPart(encoded, maxMLDSAHeaderBytes)
	var h header
	if err != nil || json.Unmarshal(b, &h, json.RejectUnknownMembers(true)) != nil ||
		!mldsaFields(h.Key) || len(h.Key) > 256 || h.Algorithm != Algorithm || h.Type != "JWT" {
		return header{}, &Error{Code: AssertionInvalid}
	}
	return h, nil
}

// MLDSAKeyID selects a stored key, not authority. the caller must still verify
// the assertion and check the current grant and replay state.
func MLDSAKeyID(token string) (string, error) {
	if len(token) > MaxAssertionBytes {
		return "", &Error{Code: AssertionInvalid}
	}
	p := strings.Split(token, ".")
	if len(p) != 3 || p[1] == "" || len(p[2]) != base64.RawURLEncoding.EncodedLen(SignatureSize) {
		return "", &Error{Code: AssertionInvalid}
	}
	h, err := parseMLDSAHeader(p[0])
	if err != nil {
		return "", err
	}
	return h.Key, nil
}

// rotation audience binds the current-key assertion to the exact replacement
// key. a scoped bearer token alone cannot replace an identity's signing key.
func (public PublicKey) RotationAudience(audience, replacementID string) string {
	digest := sha256.Sum256(append([]byte("tnl publisher rotation ML-DSA-65 v1\x00"), public...))
	return audience + "#" + replacementID + "." + base64.RawURLEncoding.EncodeToString(digest[:])
}

func (public PublicKey) Verify(token, clientID, keyID, grantID, audience string, now time.Time) (Assertion, error) {
	if !mldsaFields(clientID, keyID, grantID, audience) || len(token) > MaxAssertionBytes || now.Unix() <= 0 {
		return Assertion{}, &Error{Code: AssertionInvalid}
	}
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return Assertion{}, &Error{Code: AssertionInvalid}
	}
	h, he := parseMLDSAHeader(p[0])
	cb, ce := decodeMLDSAPart(p[1], maxMLDSAClaimsBytes)
	sig, se := decodeMLDSAPart(p[2], SignatureSize)
	var c claims
	if he != nil || ce != nil || se != nil || json.Unmarshal(cb, &c, json.RejectUnknownMembers(true)) != nil ||
		h.Key != keyID || c.Issuer != clientID || c.Subject != clientID || c.Grant != grantID || c.Audience != audience ||
		c.Issued <= 0 || c.Issued > now.Unix()+5 || c.Issued < now.Add(-AssertionLifetime).Unix() ||
		c.Expires <= now.Unix() || c.Expires <= c.Issued || c.Expires-c.Issued > int64(AssertionLifetime/time.Second) {
		return Assertion{}, &Error{Code: AssertionInvalid}
	}
	nonce, err := decodeMLDSAPart(c.ID, 24)
	if err != nil || len(nonce) != 24 {
		return Assertion{}, &Error{Code: AssertionInvalid}
	}
	if err := verify(public, []byte(p[0]+"."+p[1]), sig); err != nil {
		return Assertion{}, err
	}
	return Assertion{c.ID, keyID, grantID, time.Unix(c.Expires, 0).UTC()}, nil
}

func (private PrivateKey) SignRun(urlID, retry string) (string, error) {
	if !mldsaFields(urlID, retry) {
		return "", &Error{Code: AssertionInvalid}
	}
	signature, err := sign(private, runMessage(urlID, retry))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(signature), nil
}
func (public PublicKey) VerifyRun(proof, urlID, retry string) ([32]byte, error) {
	if len(proof) != base64.RawURLEncoding.EncodedLen(SignatureSize) || !mldsaFields(urlID, retry) {
		return [32]byte{}, &Error{Code: AssertionInvalid}
	}
	sig, err := decodeMLDSAPart(proof, SignatureSize)
	if err != nil {
		return [32]byte{}, &Error{Code: SignatureInvalid, Cause: err}
	}
	if err := verify(public, runMessage(urlID, retry), sig); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("tnl publisher run retry v1\x00"), sig...)), nil
}
