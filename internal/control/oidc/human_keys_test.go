package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/oidctest"
)

func humanClaims(issuer string) map[string]any {
	now := time.Now()
	return map[string]any{"iss": issuer, "sub": "member", "aud": "tnl-control", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
}

func TestHumanIssuerRejectsClassicalSignaturesWithoutFetchingClassicalKeys(t *testing.T) {
	p := newTestProvider(t, "")
	verifier, err := NewVerifier(VerifierConfig{Issuer: p.issuer, ClientID: "tnl-control", HTTPClient: p.client})
	if err != nil {
		t.Fatal(err)
	}
	raw := oidctest.NewSigner(t).Token(t, "rsa-key", humanClaims(p.issuer))
	if _, err := verifier.Verify(t.Context(), raw); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("classical signature = %v", err)
	}
	if !verifier.(*providerVerifier).keySet.(*humanKeySet).fetched.IsZero() {
		t.Fatal("classical token triggered a signing-key request")
	}
	if _, err := verifier.Verify(t.Context(), p.signer.Token(t, "key-1", humanClaims(p.issuer))); err != nil {
		t.Fatal(err)
	}
}

func TestHumanIssuerKeySetRejectsInvalidAKPAndIgnoresOtherAlgorithms(t *testing.T) {
	for _, variant := range []string{"private", "wrong_type", "wrong_size", "padding", "wrong_use", "wrong_ops", "duplicate", "other_algorithm"} {
		t.Run(variant, func(t *testing.T) {
			p := newTestProvider(t, "")
			key := p.signer.JWK("key-1")
			keys := []any{key}
			switch variant {
			case "private":
				key["priv"] = ""
			case "wrong_type":
				key["kty"] = "RSA"
			case "wrong_size":
				key["pub"] = base64.RawURLEncoding.EncodeToString(make([]byte, 1951))
			case "padding":
				key["pub"] += "="
			case "wrong_use":
				key["use"] = "enc"
			case "wrong_ops":
				keys = []any{map[string]any{"alg": key["alg"], "kid": key["kid"], "kty": key["kty"], "pub": key["pub"], "key_ops": []string{"sign"}}}
			case "duplicate":
				keys = append(keys, key)
			case "other_algorithm":
				keys = append(keys, map[string]any{"alg": "RS256", "kty": "RSA", "n": "not-even-a-valid-key"})
			}
			client := *p.client
			client.Transport = testutil.HTTPClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/jwks" {
					return jsonKeyResponse(t, keys), nil
				}
				return p.client.Transport.RoundTrip(r)
			})).Transport
			verifier, err := NewVerifier(VerifierConfig{Issuer: p.issuer, ClientID: "tnl-control", HTTPClient: &client})
			if err != nil {
				t.Fatal(err)
			}
			_, err = verifier.Verify(t.Context(), p.signer.Token(t, "key-1", humanClaims(p.issuer)))
			if variant == "other_algorithm" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var fetch *keyFetchError
				if !errors.Is(err, ErrUnavailable) || !errors.As(err, &fetch) {
					t.Fatalf("invalid key = %v", err)
				}
			}
		})
	}
}

func TestHumanIssuerRefreshesNewKeyAndDoesNotTrustRetiredOrStaleKeys(t *testing.T) {
	p := newTestProvider(t, "")
	next := oidctest.NewMLDSASigner(t)
	var phase atomic.Int32
	var fetched atomic.Int32
	cause := errors.New("private provider address")
	client := *p.client
	client.Transport = testutil.HTTPClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/jwks" {
			return p.client.Transport.RoundTrip(r)
		}
		fetched.Add(1)
		switch phase.Load() {
		case 0:
			return jsonKeyResponse(t, []any{p.signer.JWK("key-1")}), nil
		case 1:
			return jsonKeyResponse(t, []any{p.signer.JWK("key-1"), next.JWK("key-2")}), nil
		case 2:
			return jsonKeyResponse(t, []any{next.JWK("key-2")}), nil
		default:
			return nil, cause
		}
	})).Transport
	verifier, err := NewVerifier(VerifierConfig{Issuer: p.issuer, ClientID: "tnl-control", HTTPClient: &client})
	if err != nil {
		t.Fatal(err)
	}
	first := p.signer.Token(t, "key-1", humanClaims(p.issuer))
	if _, err := verifier.Verify(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	phase.Store(1)
	second := next.Token(t, "key-2", humanClaims(p.issuer))
	if _, err := verifier.Verify(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if fetched.Load() != 2 {
		t.Fatalf("new key fetches=%d", fetched.Load())
	}
	keySet := verifier.(*providerVerifier).keySet.(*humanKeySet)
	phase.Store(2)
	keySet.fetched = time.Now().Add(-2 * time.Minute)
	if _, err := verifier.Verify(t.Context(), first); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("retired key=%v", err)
	}
	phase.Store(3)
	if _, err := verifier.Verify(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	keySet.fetched = time.Now().Add(-2 * time.Minute)
	if _, err := verifier.Verify(t.Context(), second); !errors.Is(err, ErrUnavailable) || !errors.Is(err, cause) {
		t.Fatalf("stale key after outage=%v", err)
	}
}

func TestHumanIssuerConcurrentKeyFetchAndCancellation(t *testing.T) {
	signer := oidctest.NewMLDSASigner(t)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	client := testutil.HTTPClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return jsonKeyResponse(t, []any{signer.JWK("key-1")}), nil
	}))
	keys := &humanKeySet{client: client, uri: "https://issuer.example/keys", gate: make(chan struct{}, 1)}
	raw := signer.Token(t, "key-1", humanClaims("https://issuer.example"))
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			if _, err := keys.VerifySignature(t.Context(), raw); err != nil {
				t.Error(err)
			}
		})
	}
	<-started
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("caller stopped")
	cancel(cause)
	if _, err := keys.VerifySignature(ctx, raw); !errors.Is(err, cause) {
		t.Fatalf("waiting cancellation=%v", err)
	}
	close(release)
	wait.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent key fetches=%d", calls.Load())
	}
	bad := raw[:len(raw)-8] + "AAAAAAAA"
	if _, err := keys.VerifySignature(t.Context(), bad); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("modified signature=%v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("invalid signature triggered a key refresh")
	}
}

func TestHumanIssuerRejectsUnapprovedProtectedHeadersBeforeKeyFetch(t *testing.T) {
	keys := &humanKeySet{}
	for _, header := range []string{
		`{"alg":"RS256","kid":"key-1","typ":"JWT"}`,
		`{"alg":"ML-DSA-65","kid":"key-1","typ":"at+jwt"}`,
		`{"alg":"ML-DSA-65","kid":"key-1","typ":"JWT","crit":["custom"]}`,
		`{"alg":"ML-DSA-65","kid":"key-1","typ":"JWT","jwk":{}}`,
		`{"alg":"ML-DSA-65","kid":"key-1","typ":"JWT","b64":false}`,
	} {
		raw := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30." + base64.RawURLEncoding.EncodeToString(make([]byte, 3309))
		if _, err := keys.VerifySignature(t.Context(), raw); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("header accepted: %v", err)
		}
	}
}

func jsonKeyResponse(t *testing.T, keys []any) *http.Response {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}
}
