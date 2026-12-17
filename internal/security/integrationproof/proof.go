// package integrationproof binds installation and publisher proofs to a
// control origin and request. only control state can approve an installation.
package integrationproof

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"

	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const (
	installPath  = "/v1/integration-setups"
	registerPath = "/v1/publisher/integrations"
)

var ErrProof = errors.New("integration proof is invalid")
var ErrUnavailable = errors.New("could not confirm the integration")

type Installation struct {
	ResourceID, RuntimeIdentity, RuntimeRoleID, ComputeResource, LauncherARN string
	VerifiedAt                                                               time.Time
}

// use the same ordered fields on both sides, independent of JSON object order.
func binding(fields ...string) string {
	b, err := json.Marshal(fields)
	if err != nil {
		return ""
	}
	return fingerprint(b)
}

func fingerprint(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func installBinding(origin string, r controlv1.IntegrationInstallation) string {
	return binding("tnl installation v1", origin+installPath, r.Team, r.IntegrationId, r.Spec.Name,
		string(r.Spec.Provider), string(r.Spec.Compute), r.Spec.AccountId, r.Spec.Region, r.StackArn, r.RuntimeRoleId)
}

func registrationBinding(origin string, r controlv1.IntegrationPublisherRequest) string {
	if app := r.App; app != nil {
		return binding("tnl app publisher v1", origin+registerPath, r.Reference, r.PublicKey, app.Team, app.Project, app.Environment)
	}
	return binding("tnl publisher v1", origin+registerPath, r.Reference, r.ActivationId, r.PublicKey)
}

func parseKey(encoded string) (publisherproof.PublicKey, error) {
	if len(encoded) != base64.RawURLEncoding.EncodedLen(publisherproof.PublicKeySize) || strings.ContainsAny(encoded, "\r\n") {
		return nil, ErrProof
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, ErrProof
	}
	return publisherproof.NewPublicKey(raw)
}

// the process signs independently of the installation. a report or a lease
// contains no bearer token; using an assignment requires this same key again.
func Registration(origin, ref, activation string, app *controlv1.IntegrationAppSelection, key publisherproof.PrivateKey, now time.Time) (controlv1.IntegrationPublisherRequest, error) {
	var r controlv1.IntegrationPublisherRequest
	pub, err := key.PublicKey()
	if err != nil {
		return r, err
	}
	r.Reference, r.ActivationId, r.App = ref, activation, app
	r.PublicKey = base64.RawURLEncoding.EncodeToString(pub)
	r.Assertion, err = key.Sign(ref, fingerprint(pub), registrationBinding(origin, r), origin+registerPath, now)
	return r, err
}

func VerifyProcess(origin string, r controlv1.IntegrationPublisherRequest, now time.Time) (publisherproof.PublicKey, time.Time, error) {
	if app := r.App; app != nil && (r.ActivationId != "" || !naming.ValidAuthorityLabel(app.Team) ||
		!naming.ValidProjectKey(app.Project) || !naming.ValidServiceName(app.Environment) || app.Environment == "local") {
		return nil, time.Time{}, ErrProof
	}
	key, err := parseKey(r.PublicKey)
	if err != nil || !opaqueid.Valid(r.Reference, opaqueid.IntegrationSetupPrefix) ||
		r.ActivationId != "" && !opaqueid.Valid(r.ActivationId, opaqueid.ActivationPrefix) {
		return nil, time.Time{}, ErrProof
	}
	a, err := key.Verify(r.Assertion, r.Reference, fingerprint(key), registrationBinding(origin, r), origin+registerPath, now)
	if err != nil {
		return nil, time.Time{}, ErrProof
	}
	return key, a.Until, nil
}

func hostEvidence(key publisherproof.PrivateKey, scope, audience string, now time.Time) (controlv1.IntegrationEvidence, error) {
	var e controlv1.IntegrationEvidence
	pub, err := key.PublicKey()
	if err != nil {
		return e, err
	}
	e.HostKey = base64.RawURLEncoding.EncodeToString(pub)
	e.HostAssertion, err = key.Sign("host", fingerprint(pub), scope, audience, now)
	return e, err
}

func HostInstallation(origin string, r controlv1.IntegrationInstallation, key publisherproof.PrivateKey, now time.Time) (controlv1.IntegrationEvidence, error) {
	return hostEvidence(key, installBinding(origin, r), origin+installPath, now)
}

func HostFingerprint(key publisherproof.PrivateKey) (string, error) {
	pub, err := key.PublicKey()
	if err != nil {
		return "", err
	}
	return "sha256:" + fingerprint(pub), nil
}

func HostPublisher(origin string, r controlv1.IntegrationPublisherRequest, key publisherproof.PrivateKey, now time.Time) (controlv1.IntegrationEvidence, error) {
	return hostEvidence(key, registrationBinding(origin, r), origin+registerPath, now)
}

func verifyHost(e controlv1.IntegrationEvidence, scope, audience string, now time.Time) (Installation, error) {
	pub, err := parseKey(e.HostKey)
	if err != nil || e.Aws != nil {
		return Installation{}, ErrProof
	}
	id := fingerprint(pub)
	a, err := pub.Verify(e.HostAssertion, "host", id, scope, audience, now)
	if err != nil {
		return Installation{}, ErrProof
	}
	return Installation{ResourceID: "host:" + id, RuntimeIdentity: "sha256:" + id, VerifiedAt: a.Until.Add(-publisherproof.AssertionLifetime)}, nil
}

func VerifyHostInstallation(origin string, r controlv1.IntegrationInstallation, now time.Time) (Installation, error) {
	if r.Spec.Provider != "host" || r.Spec.Compute != "host" || r.Spec.AccountId != "" || r.Spec.Region != "" ||
		r.StackArn != "" || r.RuntimeRoleId != "" || !naming.ValidServiceName(r.Spec.Name) {
		return Installation{}, ErrProof
	}
	return verifyHost(r.Evidence, installBinding(origin, r), origin+installPath, now)
}

func VerifyHostPublisher(origin string, r controlv1.IntegrationPublisherRequest, key publisherproof.PublicKey, resource string, now time.Time) (string, time.Time, error) {
	scope := registrationBinding(origin, r)
	p, err := verifyHost(r.Evidence, scope, origin+registerPath, now)
	if err != nil || r.ActivationId != "" || p.ResourceID != resource || r.PublicKey == r.Evidence.HostKey {
		return "", time.Time{}, ErrProof
	}
	if r.App != nil {
		// include the original selector in the process identity. a renewal
		// keeps signing those names even after control renames the environment.
		return "app:" + scope, p.VerifiedAt, nil
	}
	return "process:" + fingerprint(key), p.VerifiedAt, nil
}
