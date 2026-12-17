//go:build !js || !wasm

package deployment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// AppAuthorizer pins one reviewed installation and one app selection. it
// doesn't hold an installation key, a process lease or a service certificate.
type AppAuthorizer struct {
	host    Host
	pairing HostPairing
	app     controlv1.IntegrationAppSelection
}

func (h Host) AppAuthorizer(project, environment string) (*AppAuthorizer, error) {
	app, err := selectApp(project, environment)
	if err != nil {
		return nil, err
	}
	files, err := h.files()
	if err != nil {
		return nil, err
	}
	pairing, err := h.saved(files)
	if err != nil {
		return nil, err
	}
	if err := pairing.checkKey(files); err != nil {
		return nil, err
	}
	return &AppAuthorizer{h, pairing, app}, nil
}

func (a *AppAuthorizer) ControlURL() string { return a.pairing.Server }
func (a *AppAuthorizer) Reference() string  { return a.pairing.Setup.Reference }

// Authorize verifies the process signature before countersigning. serialize
// with local unpair so an old caller cannot switch to a replacement host.
func (a *AppAuthorizer) Authorize(ctx context.Context, registration []byte) (data []byte, result error) {
	var request controlv1.IntegrationPublisherRequest
	if len(registration) > 16<<10 || json.Unmarshal(registration, &request, json.RejectUnknownMembers(true)) != nil ||
		request.App == nil || *request.App != a.app || request.ActivationId != "" ||
		request.Reference != a.Reference() || request.Evidence != (controlv1.IntegrationEvidence{}) {
		return nil, ErrAssignment
	}
	files, err := a.host.files()
	if err != nil {
		return nil, err
	}
	lock, err := files.Lock(ctx, "pair.lock")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := lock.Close(); err != nil {
			data, result = nil, errors.Join(result, err)
		}
	}()
	current, err := a.host.saved(files)
	if err != nil {
		return nil, err
	}
	if current.Server != a.ControlURL() || current.Setup.Reference != a.Reference() || current.Fingerprint != a.pairing.Fingerprint {
		return nil, ErrHostConflict
	}
	now := time.Now()
	if _, _, err := integrationproof.VerifyProcess(a.ControlURL(), request, now); err != nil {
		return nil, err
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	evidence, err := current.evidence(files)(ctx, a.ControlURL(), request, now)
	if err != nil {
		return nil, err
	}
	return json.Marshal(evidence)
}
