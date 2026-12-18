package tnl

import (
	"context"
	"os"

	"github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
)

type AppAuthorizerOptions struct {
	Project     string // TEAM/PROJECT
	Environment string
	Integration string // required if several hosts are paired
	StateDir    string
}

// AppAuthorizer countersigns portable HTTP app registrations on a paired host.
// choose a dedicated environment when its handlers have different owners.
type AppAuthorizer struct{ signer *deployment.AppAuthorizer }

func NewAppAuthorizer(options AppAuthorizerOptions) (*AppAuthorizer, error) {
	root := options.StateDir
	if root == "" {
		root = os.Getenv("TNL_STATE_DIR")
	}
	if root == "" {
		var err error
		root, err = state.DefaultDir()
		if err != nil {
			return nil, err
		}
	}
	host, err := deployment.SelectHost(root, options.Integration)
	if err != nil {
		return nil, err
	}
	signer, err := host.AppAuthorizer(options.Project, options.Environment)
	if err != nil {
		return nil, err
	}
	return &AppAuthorizer{signer}, nil
}

func (a *AppAuthorizer) ControlURL() string { return a.signer.ControlURL() }
func (a *AppAuthorizer) Reference() string  { return a.signer.Reference() }

// Authorize takes the SDK's registration JSON and returns its signed response.
// the caller must authenticate and authorize the app on every request, including
// renewals. approval covers all HTTP app bindings in the selected environment.
func (a *AppAuthorizer) Authorize(ctx context.Context, registration []byte) ([]byte, error) {
	if a == nil || a.signer == nil {
		return nil, ErrPublisherScope
	}
	return a.signer.Authorize(ctx, registration)
}
