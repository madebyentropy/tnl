package ingress

import (
	"context"
	"errors"
	"net/http"

	"github.com/madebyentropy/tnl/internal/control/api/private/process"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

func (s *service) GetIngressRTTCertificate(ctx context.Context, id ingressv1.IngressID, params ingressv1.GetIngressRTTCertificateParams) (ingressv1.IngressRTTCertificate, error) {
	if !process.Allowed(ctx, id, params.IngressRunId, "") {
		return ingressv1.IngressRTTCertificate{}, process.Denied()
	}
	identity, ok := ingressLeaseIdentity(id, params.IngressRunId, params.IngressLeaseRevision)
	if !ok {
		return ingressv1.IngressRTTCertificate{}, serverhttp.NewProblemError(400, "invalid_request", "invalid ingress certificate lease")
	}
	cert, err := s.store.GetIngressTransportCertificate(ctx, params.Origin, identity)
	if errors.Is(err, controlstate.ErrIngressCertificateUnavailable) {
		return ingressv1.IngressRTTCertificate{}, serverhttp.NewProblemError(404, "not_found", "ingress certificate is not available for this lease")
	}
	if err != nil {
		return ingressv1.IngressRTTCertificate{}, s.storeError(ctx, err)
	}
	if !process.Allowed(ctx, id, params.IngressRunId, cert.IngressPoolID) {
		return ingressv1.IngressRTTCertificate{}, process.Denied()
	}
	return ingressv1.IngressRTTCertificate{
		Origin: cert.Origin, IngressPoolId: cert.IngressPoolID, Hostname: cert.Hostname,
		CertificatePem: string(cert.CertificatePEM), PrivateKeyPem: string(cert.PrivateKeyPEM), NotAfter: cert.NotAfter,
	}, nil
}

func (s generatedServer) GetIngressRTTCertificate(w http.ResponseWriter, r *http.Request, id ingressv1.IngressID, params ingressv1.GetIngressRTTCertificateParams) {
	cert, err := s.handler.service.GetIngressRTTCertificate(r.Context(), id, params)
	if s.handler.writeServiceError(w, r, err) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	serverhttp.WriteJSON(w, http.StatusOK, cert)
}
