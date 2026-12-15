package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
)

// public endpoint tests issue their own client material; connectors do not
// export application client certificates or maintain a local certificate cache.
func issueServiceClientCertificate(t *testing.T, f *privateSeparatedFixture, service, device string) tls.Certificate {
	t.Helper()
	return issueVisitorCertificate(t, f.identity.routes, service, device)
}

func issueVisitorCertificate(t *testing.T, control *clientcontrol.Client, service, device string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := control.IssueServiceClientCertificate(t.Context(), service, device, csr)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	material, err := tls.X509KeyPair([]byte(issued.CertificatePem), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return material
}
