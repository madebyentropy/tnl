package oidc

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// human issuer signatures use rfc 9964 independently of external workload
// algorithms. go-oidc retains discovery and claim validation; this key set owns
// the signature check with the standard library and an empty ml-dsa context.
type humanKeySet struct {
	client  *http.Client
	uri     string
	gate    chan struct{}
	keys    map[string]*mldsa.PublicKey
	fetched time.Time
}

func (k *humanKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	parts := strings.Split(raw, ".")
	if len(raw) > 64<<10 || len(parts) != 3 || len(parts[0]) > 2048 {
		return nil, ErrUnauthenticated
	}
	hb, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, ErrUnauthenticated
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}
	decoder := json.NewDecoder(bytes.NewReader(hb))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&header) != nil || decoder.Decode(new(any)) != io.EOF ||
		header.Algorithm != "ML-DSA-65" || header.Type != "JWT" || !validClaim(header.KeyID, 128) {
		return nil, ErrUnauthenticated
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(signature) != 3309 {
		return nil, ErrUnauthenticated
	}
	key, err := k.key(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), signature, nil); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, ErrUnauthenticated
	}
	return payload, nil
}

func (k *humanKeySet) key(ctx context.Context, id string) (*mldsa.PublicKey, error) {
	started := time.Now()
	select {
	case k.gate <- struct{}{}:
		defer func() { <-k.gate }()
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if key := k.keys[id]; key != nil && time.Since(k.fetched) < time.Minute {
		return key, nil
	}
	// concurrent callers share the refresh that finished while they waited.
	if k.fetched.Before(started) {
		keys, err := k.fetch(ctx)
		if err != nil {
			return nil, err
		}
		k.keys, k.fetched = keys, time.Now()
	}
	if key := k.keys[id]; key != nil {
		return key, nil
	}
	return nil, ErrUnauthenticated
}

func (k *humanKeySet) fetch(ctx context.Context) (map[string]*mldsa.PublicKey, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, k.uri, nil)
	if err != nil {
		return nil, &keyFetchError{err}
	}
	response, err := k.client.Do(request)
	if err != nil {
		return nil, &keyFetchError{err}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, &keyFetchError{errors.New("signing key request did not return HTTP 200")}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
	if err != nil {
		return nil, &keyFetchError{err}
	}
	if len(body) > 256<<10 {
		return nil, &keyFetchError{errors.New("signing key response exceeds its size limit")}
	}
	var document struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, &keyFetchError{err}
	}
	if len(document.Keys) > 128 {
		return nil, &keyFetchError{errors.New("signing key response exceeds its key limit")}
	}
	keys := make(map[string]*mldsa.PublicKey)
	for _, raw := range document.Keys {
		var value struct {
			Algorithm  string          `json:"alg"`
			Type       string          `json:"kty"`
			ID         string          `json:"kid"`
			Public     string          `json:"pub"`
			Private    json.RawMessage `json:"priv"`
			Use        string          `json:"use"`
			Operations []string        `json:"key_ops"`
		}
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, &keyFetchError{err}
		}
		if value.Algorithm != "ML-DSA-65" {
			continue
		}
		if value.Type != "AKP" || !validClaim(value.ID, 128) || len(value.Private) != 0 ||
			value.Use != "" && value.Use != "sig" ||
			len(value.Operations) != 0 && (len(value.Operations) != 1 || value.Operations[0] != "verify") ||
			len(value.Public) != 2603 || keys[value.ID] != nil {
			return nil, &keyFetchError{errors.New("issuer verification key is invalid")}
		}
		public, err := base64.RawURLEncoding.Strict().DecodeString(value.Public)
		if err != nil {
			return nil, &keyFetchError{err}
		}
		if len(public) != 1952 {
			return nil, &keyFetchError{errors.New("issuer verification key encoding is invalid")}
		}
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
		if err != nil {
			return nil, &keyFetchError{err}
		}
		keys[value.ID] = key
	}
	return keys, nil
}
