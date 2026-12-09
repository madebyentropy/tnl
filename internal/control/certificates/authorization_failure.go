package certificates

import (
	"fmt"

	"github.com/madebyentropy/tnl/internal/control/certificates/acme"
	"github.com/madebyentropy/tnl/internal/failure"
)

// authorizationRejected keeps the provider cause for inspection, but renders
// only the checked identifier and an authored message, never CA detail or tokens.
type authorizationRejected struct {
	hostname string
	cause    error
}

type authorizationStatusUnknown struct{}

func (*authorizationStatusUnknown) Error() string {
	return "certificate authorization has an unsupported status"
}
func (*authorizationStatusUnknown) Code() string { return "certificate.authorization_status_unknown" }
func (*authorizationStatusUnknown) FailureReason() failure.Reason {
	return failure.ServerCertificateFailed
}

func (e *authorizationRejected) Error() string {
	return fmt.Sprintf("certificate authorization was rejected for %q", e.hostname)
}
func (e *authorizationRejected) Code() string   { return "certificate.authorization_rejected" }
func (e *authorizationRejected) Terminal() bool { return true }
func (e *authorizationRejected) FailureReason() failure.Reason {
	return failure.ServerCertificateRejected
}
func (e *authorizationRejected) Unwrap() error { return e.cause }

func rejectedAuthorization(remote acme.Authorization, challengeURL string) error {
	var cause error
	for _, challenge := range remote.Challenges {
		if challenge.URL == challengeURL && challenge.Error != nil {
			cause = challenge.Error
			break
		}
	}
	return &authorizationRejected{hostname: authorizationIdentifier(remote), cause: cause}
}
