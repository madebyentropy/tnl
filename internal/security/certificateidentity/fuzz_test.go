package certificateidentity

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

func FuzzSuppliedCertificate(f *testing.F) {
	now := time.Unix(1_800_000_000, 0).UTC()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, ed25519.SeedSize))
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		f.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		f.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"*.example.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), key)
	if err != nil {
		f.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		f.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	f.Add(chain, "app.example.test", int64(0))
	f.Add(chain, "nested.app.example.test", int64(3600))
	f.Add([]byte{}, "", int64(-1))
	f.Fuzz(func(t *testing.T, data []byte, hostname string, offset int64) {
		if len(data) > 128<<10+1 || len(hostname) > 512 {
			t.Skip()
		}
		at := now.Add(time.Duration(offset%86400) * time.Second)
		names := []string{hostname}
		got, err := ValidateSuppliedChain(data, names, at, roots)
		loaded, loadErr := LoadSupplied(data, private, names, at)
		if err != nil {
			return
		}
		if got.Leaf == nil || !Covers(got.Leaf.DNSNames, hostname) || !got.ExpiresAt.After(at) ||
			got.ExpiresAt.After(root.NotAfter) || got.ExpiresAt.After(got.Leaf.NotAfter) {
			t.Fatal("supplied chain broadened its name or validity")
		}
		if _, err := ValidateSuppliedChain(data, names, at, x509.NewCertPool()); err == nil {
			t.Fatal("supplied chain established its own trust")
		}
		if loadErr == nil && (len(loaded.Certificate) == 0 || !bytes.Equal(loaded.Certificate[0], got.Leaf.Raw)) {
			t.Fatal("loaded key material selected a different certificate")
		}
		if _, err := ValidateSuppliedChain(append(bytes.Clone(data), []byte("garbage")...), names, at, roots); err == nil {
			t.Fatal("trailing material was silently skipped")
		}
	})
}
