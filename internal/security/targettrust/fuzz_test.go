package targettrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func FuzzTrustBundle(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	now := time.Unix(1_800_000_000, 0)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		f.Fatal(err)
	}
	seed := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	f.Add(seed)
	f.Add(append([]byte("garbage\n"), seed...))
	f.Add(bytes.Repeat(seed, 33))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		pool, canonical, err := decodeBundle(data)
		if err != nil {
			if pool != nil || canonical != nil {
				t.Fatal("failed bundle decode returned trust")
			}
			return
		}
		if len(data) > maxBundleBytes || len(canonical) == 0 || len(canonical) > maxBundleBytes {
			t.Fatal("bundle escaped its byte bounds")
		}
		again, encoded, err := decodeBundle(canonical)
		if err != nil || !bytes.Equal(encoded, canonical) || !pool.Equal(again) {
			t.Fatal("bundle normalization was not idempotent")
		}
		// encoding, order and duplicates must not change approved trust.
		var blocks [][]byte
		for rest := canonical; len(rest) > 0; {
			block, remaining := pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" {
				t.Fatal("canonical bundle contained non-certificate bytes")
			}
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid {
				t.Fatal("approved trust contained a non-CA certificate")
			}
			blocks = append(blocks, pem.EncodeToMemory(block))
			rest = remaining
		}
		if len(blocks) <= 16 && 2*len(canonical) <= maxBundleBytes {
			var reordered []byte
			for i := len(blocks) - 1; i >= 0; i-- {
				reordered = append(reordered, blocks[i]...)
				reordered = append(reordered, blocks[i]...)
			}
			other, normalized, err := decodeBundle(reordered)
			if err != nil || !bytes.Equal(canonical, normalized) || !pool.Equal(other) {
				t.Fatal("order or duplicate CAs changed approved trust")
			}
		}
	})
}
