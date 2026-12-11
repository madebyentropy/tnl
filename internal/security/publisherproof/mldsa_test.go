package publisherproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMLDSAAssertionBindsClientKeyGrantAudienceAndLifetime(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	audience := "https://control.example/v1/publisher-token"
	jwt, err := private.Sign("client", "key", "grant", audience, now)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := MLDSAKeyID(jwt); err != nil || key != "key" {
		t.Fatalf("key selector = %q, %v", key, err)
	}
	if a, err := public.Verify(jwt, "client", "key", "grant", audience, now); err != nil || a.ID == "" || !a.Until.Equal(now.Add(time.Minute)) {
		t.Fatalf("valid proof = %+v, %v", a, err)
	}
	for _, tc := range []struct {
		client, key, grant, audience string
		at                           time.Time
		token                        string
	}{
		{"other", "key", "grant", audience, now, jwt}, {"client", "other", "grant", audience, now, jwt}, {"client", "key", "other", audience, now, jwt}, {"client", "key", "grant", "https://other.example", now, jwt},
		{"client", "key", "grant", audience, now.Add(time.Minute), jwt}, {"client", "key", "grant", audience, now.Add(-6 * time.Second), jwt}, {"client", "key", "grant", audience, now, jwt + "x"}, {"client", "key", "grant", audience, now, strings.Repeat("a", MaxAssertionBytes+1)},
	} {
		if _, err := public.Verify(tc.token, tc.client, tc.key, tc.grant, tc.audience, tc.at); err == nil {
			t.Fatal("out-of-scope or expired proof accepted")
		}
	}
}

func TestMLDSARunProofBindsExactURLAndRetry(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := private.SignRun("url_one", "retry_one")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := public.VerifyRun(proof, "url_one", "retry_one")
	if err != nil || secret == ([32]byte{}) {
		t.Fatal("valid run proof failed")
	}
	repeated, err := private.SignRun("url_one", "retry_one")
	if err != nil || proof != repeated {
		t.Fatal("proof is not retry-stable")
	}
	for _, pair := range [][2]string{{"url_two", "retry_one"}, {"url_one", "retry_two"}, {"url_one\x00retry_one", ""}} {
		if _, err := public.VerifyRun(proof, pair[0], pair[1]); err == nil {
			t.Fatal("run proof crossed its retry boundary")
		}
	}
	other, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.VerifyRun(proof, "url_one", "retry_one"); err == nil {
		t.Fatal("foreign key accepted")
	}
}

func signedMLDSATestToken(t testing.TB, private PrivateKey, h, c string) string {
	t.Helper()
	message := base64.RawURLEncoding.EncodeToString([]byte(h)) + "." + base64.RawURLEncoding.EncodeToString([]byte(c))
	signature, err := sign(private, []byte(message))
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestMLDSASignedMalformedAssertionsFailClosed(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	const h = `{"alg":"ML-DSA-65","typ":"JWT","kid":"key"}`
	const c = `{"iss":"client","sub":"client","aud":"audience","jti":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","grant_id":"grant","iat":1800000000,"exp":1800000060}`
	valid := signedMLDSATestToken(t, private, h, c)
	if _, err := public.Verify(valid, "client", "key", "grant", "audience", now); err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{
		"classical algorithm":  {strings.Replace(h, Algorithm, "EdDSA", 1), c},
		"other parameter set":  {strings.Replace(h, Algorithm, "ML-DSA-87", 1), c},
		"missing algorithm":    {`{"typ":"JWT","kid":"key"}`, c},
		"null algorithm":       {strings.Replace(h, `"ML-DSA-65"`, "null", 1), c},
		"critical extension":   {strings.Replace(h, `}`, `,"crit":["other"]}`, 1), c},
		"embedded key":         {strings.Replace(h, `}`, `,"jwk":{"kty":"AKP"}}`, 1), c},
		"unprotected payload":  {strings.Replace(h, `}`, `,"b64":false}`, 1), c},
		"duplicate algorithm":  {strings.Replace(h, `}`, `,"alg":"ML-DSA-65"}`, 1), c},
		"duplicate selector":   {strings.Replace(h, `}`, `,"kid":"key"}`, 1), c},
		"selector too long":    {strings.Replace(h, `"key"`, `"`+strings.Repeat("a", 257)+`"`, 1), c},
		"header too long":      {strings.Repeat(" ", maxMLDSAHeaderBytes) + h, c},
		"claim too long":       {h, strings.Repeat(" ", maxMLDSAClaimsBytes) + c},
		"unknown claim":        {h, strings.Replace(c, `}`, `,"other":true}`, 1)},
		"duplicate claim":      {h, strings.Replace(c, `}`, `,"iss":"client"}`, 1)},
		"case folded claim":    {h, strings.Replace(c, `"iss"`, `"ISS"`, 1)},
		"null issue time":      {h, strings.Replace(c, `1800000000`, `null`, 1)},
		"missing issue time":   {h, strings.Replace(c, `"iat":1800000000,`, "", 1)},
		"zero issue time":      {h, strings.Replace(c, `1800000000`, `0`, 1)},
		"future issue time":    {h, strings.Replace(c, `1800000000`, `1800000006`, 1)},
		"old issue time":       {h, strings.Replace(c, `1800000000`, `1799999939`, 1)},
		"excess lifetime":      {h, strings.Replace(c, `1800000060`, `1800000061`, 1)},
		"integer overflow":     {h, strings.Replace(c, `1800000060`, `9223372036854775808`, 1)},
		"negative issue time":  {h, strings.Replace(c, `1800000000`, `-1`, 1)},
		"fractional expiry":    {h, strings.Replace(c, `1800000060`, `1800000060.5`, 1)},
		"string expiry":        {h, strings.Replace(c, `1800000060`, `"1800000060"`, 1)},
		"missing expiry":       {h, strings.Replace(c, `,"exp":1800000060`, "", 1)},
		"null expiry":          {h, strings.Replace(c, `1800000060`, `null`, 1)},
		"nonpositive lifetime": {h, strings.Replace(c, `1800000060`, `1800000000`, 1)},
		"short nonce":          {h, strings.Replace(c, strings.Repeat("A", 32), strings.Repeat("A", 31), 1)},
		"long nonce":           {h, strings.Replace(c, strings.Repeat("A", 32), strings.Repeat("A", 33), 1)},
		"padded nonce":         {h, strings.Replace(c, strings.Repeat("A", 32), strings.Repeat("A", 32)+"=", 1)},
		"escaped newline":      {h, strings.Replace(c, strings.Repeat("A", 32), strings.Repeat("A", 30)+`\nAA`, 1)},
		"invalid utf8":         {h, strings.Replace(c, `"client"`, "\"clien\xfft\"", 1)},
		"trailing JSON":        {h, c + `{}`},
		"null payload":         {h, `null`},
		"array payload":        {h, `[]`},
	}
	for name, parts := range cases {
		t.Run(name, func(t *testing.T) {
			token := signedMLDSATestToken(t, private, parts[0], parts[1])
			_, err := public.Verify(token, "client", "key", "grant", "audience", now)
			var failure *Error
			if !errors.As(err, &failure) || failure.Code != AssertionInvalid || !errors.Is(err, ErrProof) {
				t.Fatalf("signed malformed assertion = %v", err)
			}
		})
	}
}

func TestMLDSARejectsNoncanonicalCompactEncoding(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	token, err := private.Sign("client", "key", "grant", "audience", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	for part := range parts {
		for name, replace := range map[string]string{
			"empty": "", "padded": parts[part] + "=", "newline": parts[part][:1] + "\n" + parts[part][1:],
			"carriage return": parts[part] + "\r", "space": parts[part] + " ", "standard alphabet": "+" + parts[part][1:],
		} {
			t.Run(fmt.Sprintf("%d/%s", part, name), func(t *testing.T) {
				changed := append([]string(nil), parts...)
				changed[part] = replace
				if _, err := public.Verify(strings.Join(changed, "."), "client", "key", "grant", "audience", now); err == nil {
					t.Fatal("noncanonical compact encoding accepted")
				}
			})
		}
	}
	for _, invalid := range []string{token + ".extra", "x." + token, token + strings.Repeat("a", MaxAssertionBytes)} {
		if _, err := public.Verify(invalid, "client", "key", "grant", "audience", now); err == nil {
			t.Fatal("oversized or extra-part token accepted")
		}
	}
}

func TestMLDSARejectsClassicalKeysAndProofsWithoutFallback(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	classical := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	now := time.Unix(1800000000, 0)
	message := encode(header{"EdDSA", "JWT", "key"}) + "." + encode(claims{
		"client", "client", "audience", base64.RawURLEncoding.EncodeToString(make([]byte, 24)), "grant",
		now.Unix(), now.Add(time.Minute).Unix(),
	})
	classicalToken := message + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(classical, []byte(message)))
	classicalRun := base64.RawURLEncoding.EncodeToString(ed25519.Sign(classical, runMessage("service", "retry")))
	if _, err := public.Verify(classicalToken, "client", "key", "grant", "audience", now); err == nil {
		t.Fatal("classical assertion accepted")
	}
	if _, err := public.VerifyRun(classicalRun, "service", "retry"); err == nil {
		t.Fatal("classical run proof accepted")
	}
	if _, err := PrivateKey(classical).Sign("client", "key", "grant", "audience", now); err == nil {
		t.Fatal("classical expanded private key accepted as a seed")
	}
	token, err := private.Sign("client", "key", "grant", "audience", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PublicKey(classical.Public().(ed25519.PublicKey)).Verify(token, "client", "key", "grant", "audience", now); err == nil {
		t.Fatal("classical public key accepted")
	}
}

func TestMLDSAAssertionsAreFreshAndKeysCanSignConcurrently(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	const workers = 16
	results := make(chan Assertion, workers)
	var joined sync.WaitGroup
	for range workers {
		joined.Go(func() {
			token, err := private.Sign("client", "key", "grant", "audience", now)
			if err != nil {
				t.Error(err)
				return
			}
			assertion, err := public.Verify(token, "client", "key", "grant", "audience", now)
			if err != nil {
				t.Error(err)
				return
			}
			results <- assertion
		})
	}
	joined.Wait()
	close(results)
	seen := make(map[string]bool)
	for result := range results {
		if seen[result.ID] {
			t.Fatal("repeated assertion ID")
		}
		seen[result.ID] = true
	}
	if len(seen) != workers {
		t.Fatal("not all concurrent proofs verified")
	}
}

func TestMLDSASeedAndRunWireFixture(t *testing.T) {
	private, err := NewPrivateKey(bytes.Repeat([]byte{7}, PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	public, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := private.SignRun("svc_fixture", "retry_fixture")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(proof)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := public.VerifyRun(proof, "svc_fixture", "retry_fixture")
	if err != nil {
		t.Fatal(err)
	}
	for name, fixture := range map[string]struct {
		got  [32]byte
		want string
	}{
		"public key": {sha256.Sum256(public), "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa"},
		"signature":  {sha256.Sum256(raw), "fac3a19bc76f94f7bbcf160cff4cb206f61a251595cb4cd83677241c507fe309"},
		"retry":      {secret, "25d592412b446fcbf961a6f48b5e85cbc8e32b6938686b8886be32b126cd0e05"},
	} {
		if fmt.Sprintf("%x", fixture.got) != fixture.want {
			t.Fatalf("%s wire fixture changed", name)
		}
	}
}

func FuzzMLDSARunProof(f *testing.F) {
	private, err := NewPrivateKey(bytes.Repeat([]byte{23}, PrivateKeySize))
	if err != nil {
		f.Fatal(err)
	}
	public, err := private.PublicKey()
	if err != nil {
		f.Fatal(err)
	}
	proof, err := private.SignRun("service", "retry")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(proof, "service", "retry")
	f.Add("", "", "")
	f.Add(strings.Repeat("A", base64.RawURLEncoding.EncodedLen(SignatureSize)), "service", "retry")
	f.Fuzz(func(t *testing.T, proof, service, retry string) {
		secret, err := public.VerifyRun(proof, service, retry)
		if err != nil {
			if !errors.Is(err, ErrProof) {
				t.Fatal("invalid run proof lost its error classification")
			}
			return
		}
		if service != "service" || retry != "retry" || secret == ([32]byte{}) {
			t.Fatal("run proof crossed its signed scope")
		}
	})
}

func FuzzMLDSAAssertion(f *testing.F) {
	private, err := NewPrivateKey(bytes.Repeat([]byte{19}, PrivateKeySize))
	if err != nil {
		f.Fatal(err)
	}
	public, err := private.PublicKey()
	if err != nil {
		f.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	token, err := private.Sign("client", "key", "grant", "audience", now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(token)
	f.Add("")
	f.Add("e30.e30.AA")
	f.Add(strings.Repeat("x", MaxAssertionBytes+1))
	f.Fuzz(func(t *testing.T, token string) {
		assertion, err := public.Verify(token, "client", "key", "grant", "audience", now)
		if err != nil {
			if !errors.Is(err, ErrProof) {
				t.Fatal("invalid proof lost its error classification")
			}
			return
		}
		key, err := MLDSAKeyID(token)
		if err != nil || key != assertion.KeyID || assertion.ID == "" {
			t.Fatal("verified assertion disagrees with key selector")
		}
	})
}

func TestMLDSAVerificationRejectsWrongKeysAndModifiedSignatures(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	token, err := private.Sign("client", "key", "grant", "audience", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(token, "client", "key", "grant", "audience", now); err == nil {
		t.Fatal("assertion accepted with a foreign key")
	}
	parts := strings.Split(token, ".")
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	if _, err := public.Verify(strings.Join(parts, "."), "client", "key", "grant", "audience", now); err == nil {
		t.Fatal("modified assertion signature accepted")
	}
	proof, err := private.SignRun("service", "retry")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(proof)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	if _, err := public.VerifyRun(base64.RawURLEncoding.EncodeToString(raw), "service", "retry"); err == nil {
		t.Fatal("modified run signature accepted")
	}
}

func TestMLDSASigningRejectsInvalidFieldsAndKeys(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	for _, value := range []string{"", strings.Repeat("a", 2049), "a\x00b", "a\nb", "a\rb", "a\xffb"} {
		for at := range 4 {
			fields := []string{"client", "key", "grant", "audience"}
			fields[at] = value
			if _, err := private.Sign(fields[0], fields[1], fields[2], fields[3], now); err == nil {
				t.Fatal("invalid signing field accepted")
			}
		}
		if _, err := private.SignRun(value, "retry"); err == nil {
			t.Fatal("invalid run field accepted")
		}
		if _, err := private.SignRun("service", value); err == nil {
			t.Fatal("invalid retry field accepted")
		}
	}
	for _, size := range []int{0, 31, 33, 64} {
		key := PrivateKey(make([]byte, size))
		if _, err := key.Sign("client", "key", "grant", "audience", now); err == nil {
			t.Fatal("invalid key signed an assertion")
		}
		if _, err := key.SignRun("service", "retry"); err == nil {
			t.Fatal("invalid key signed a run proof")
		}
	}
	if _, err := private.Sign("client", strings.Repeat("k", 257), "grant", "audience", now); err == nil {
		t.Fatal("oversized selector accepted")
	}
	if _, err := private.Sign("client", "key", "grant", "audience", time.Time{}); err == nil {
		t.Fatal("unset issue time accepted")
	}
}
