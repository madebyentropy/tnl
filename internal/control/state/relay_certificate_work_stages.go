package state

import (
	"crypto/x509"
	"fmt"
	"slices"
	"time"

	"github.com/madebyentropy/tnl/internal/security/certificateidentity"
)

// Identifiers reads the authorized CSR, including old exact-hostname orders.
// the only expanded scope is this same relay service's single-label wildcard.
func (work RelayCertificateOrderWork) Identifiers() ([]string, error) {
	csr, err := x509.ParseCertificateRequest(work.CSRDER)
	if err != nil || csr.CheckSignature() != nil || !certificateidentity.DNSNamesOnly(csr.Extensions, csr.DNSNames) {
		return nil, ErrRelayCertificateWorkInvalid
	}
	names := slices.Clone(csr.DNSNames)
	slices.Sort(names)
	exact, wildcard := []string{work.TLSServerName}, []string{"*." + work.TLSServerName, work.TLSServerName}
	if !slices.Equal(names, exact) && (work.PublicControl || work.IngressPoolID != "" || !slices.Equal(names, wildcard)) {
		return nil, ErrRelayCertificateWorkInvalid
	}
	return names, nil
}

func (work RelayCertificateOrderWork) Finalization() (ACMEFinalization, error) {
	if work.State != RelayCertificateReadyToFinalize {
		return ACMEFinalization{}, ErrRelayCertificateWorkInvalid
	}
	return acmeFinalization(work.OrderURL, work.FinalizeURL, work.CSRDER, ErrRelayCertificateWorkInvalid)
}

func (work RelayCertificateOrderWork) IssuedCertificate() (IssuedCertificate, error) {
	switch work.State {
	case RelayCertificateCleaning, RelayCertificateComplete:
		return issuedCertificate(work.CertificatePEM, work.NotBefore, work.NotAfter, work.RenewAt, ErrRelayCertificateWorkInvalid)
	default:
		return IssuedCertificate{}, ErrRelayCertificateWorkInvalid
	}
}

func (work RelayCertificateOrderWork) Challenge() (ACMEAuthorizationChallenge, error) {
	switch work.State {
	case RelayCertificatePresenting, RelayCertificatePresented, RelayCertificateValidating:
		return acmeAuthorizationChallenge(certificateidentity.ChallengeDNS01, work.AuthorizationURL, work.ChallengeURL, work.ChallengeToken,
			work.ChallengeDigest, work.PresentationReference, work.AuthorizationExpiresAt, ErrRelayCertificateWorkInvalid)
	default:
		return ACMEAuthorizationChallenge{}, ErrRelayCertificateWorkInvalid
	}
}

// RecordIssuedCertificate schedules cleanup before installation. reused
// authorizations have no challenge to clean and can complete immediately.
func (work *RelayCertificateOrderWork) RecordIssuedCertificate(pem []byte, now time.Time) error {
	if work.State != RelayCertificateFinalizing {
		return ErrRelayCertificateWorkInvalid
	}
	names, err := work.Identifiers()
	if err != nil {
		return err
	}
	leaf, err := certificateidentity.ValidateIssuedCertificate(pem, work.CSRDER, names, now)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRelayCertificateWorkInvalid, err)
	}
	if err := leaf.VerifyHostname(work.TLSServerName); err != nil {
		return fmt.Errorf("%w: %w", ErrRelayCertificateWorkInvalid, err)
	}
	certificate := issuedCertificateFromLeaf(pem, leaf)
	work.CertificatePEM = certificate.PEM
	work.NotBefore, work.NotAfter, work.RenewAt = &certificate.NotBefore, &certificate.NotAfter, &certificate.RenewAt
	work.State, work.AvailableAt = RelayCertificateCleaning, now
	if work.ChallengeURL == "" {
		work.State, work.AvailableAt = RelayCertificateComplete, certificate.RenewAt
	}
	return nil
}
