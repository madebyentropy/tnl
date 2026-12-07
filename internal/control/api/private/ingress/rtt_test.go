package ingress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

func TestIngressCertificateAPIKeepsExactOriginAndLease(t *testing.T) {
	store := &ingressStoreStub{getCertificate: func(_ context.Context, origin string, lease controlstate.IngressLeaseIdentity) (controlstate.IngressTransportCertificate, error) {
		if origin != "https://ingress.example.test" || lease.IngressID != "ingress-a" || lease.IngressRunID != "run-a" || lease.IngressLeaseRevision != 2 {
			t.Fatal("lost origin or lease")
		}
		return controlstate.IngressTransportCertificate{Origin: origin, IngressPoolID: "ingress-a", Hostname: "ingress.example.test", CertificatePEM: []byte("certificate"), PrivateKeyPEM: []byte("key"), NotAfter: time.Now().Add(time.Hour)}, nil
	}}
	h := testIngressHandler(t, store, time.Now(), nil)
	target := "/internal/v1/ingresses/ingress-a/rtt-certificate?origin=https%3A%2F%2Fingress.example.test&ingress_run_id=run-a&ingress_lease_revision=2"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, authenticatedIngressRequest(http.MethodGet, target, nil))
	var cert ingressv1.IngressRTTCertificate
	decodeIngressResponse(t, w, &cert)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || cert.Origin != "https://ingress.example.test" {
		t.Fatal("invalid certificate delivery", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatal("uncredentialed certificate request accepted")
	}
}
