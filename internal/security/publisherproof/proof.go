// package publisherproof owns publisher-held ML-DSA-65 proofs. control owns the live
// grants, short-lived access tokens, and replay exclusion.
package publisherproof

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
const GrantType = "client_credentials"
const AssertionLifetime = time.Minute

var ErrProof = errors.New("publisher proof is invalid")

type header struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	Key       string `json:"kid"`
}
type claims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	ID       string `json:"jti"`
	Grant    string `json:"grant_id"`
	Issued   int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}
type Assertion struct {
	ID, KeyID, GrantID string
	Until              time.Time
}

func encode(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }

// sign binds the selected grant in the signed claims as well as in the exchange.
func Sign(clientID, keyID, grantID, audience string, private []byte, now time.Time) (string, error) {
	return PrivateKey(private).Sign(clientID, keyID, grantID, audience, now)
}

func KeyID(token string) (string, error) {
	return MLDSAKeyID(token)
}

// rotation audience binds the current-key assertion to the exact replacement
// key. a scoped bearer token alone cannot replace an identity's signing key.
func RotationAudience(audience, replacementID string, public []byte) string {
	return PublicKey(public).RotationAudience(audience, replacementID)
}

func Verify(token, clientID, keyID, grantID, audience string, public []byte, now time.Time) (Assertion, error) {
	return PublicKey(public).Verify(token, clientID, keyID, grantID, audience, now)
}

func runMessage(urlID, retry string) []byte {
	return []byte("tnl publisher run v1\x00" + urlID + "\x00" + retry)
}
func SignRun(private []byte, urlID, retry string) (string, error) {
	return PrivateKey(private).SignRun(urlID, retry)
}
func VerifyRun(public []byte, proof, urlID, retry string) ([32]byte, error) {
	return PublicKey(public).VerifyRun(proof, urlID, retry)
}
