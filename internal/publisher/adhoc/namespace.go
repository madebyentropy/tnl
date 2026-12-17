//go:build !js || !wasm

package adhoc

import (
	"context"
	"net/http"

	"github.com/madebyentropy/tnl/internal/client/auth"
	"github.com/madebyentropy/tnl/internal/client/authority"
	"github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/client/team"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
)

type NamespaceOptions struct {
	Server, ProjectTeam string
	HTTPClient          *http.Client
}

// a project with a team selects that team's namespace rather than another
// project's saved default.
func PrepareNamespace(ctx context.Context, db *state.Database, profile *state.Store, o NamespaceOptions) (*identity.Native, error) {
	if identity.RetiredCredentialVariable() != "" {
		return nil, identity.ErrSelection
	}
	c, err := control.New(o.Server, o.HTTPClient, "")
	if err != nil {
		return nil, err
	}
	a, err := authority.New(o.Server, o.HTTPClient, "")
	if err != nil {
		return nil, err
	}
	native := identity.NativeControl{Services: c, Allocations: c}
	if o.ProjectTeam == "" {
		saved, err := identity.LoadDefaultNamespace(ctx, profile, native, a)
		if err != identity.ErrSetupRequired {
			return saved, err
		}
	}
	if _, found, err := profile.ControlSession(ctx); err != nil {
		return nil, err
	} else if !found {
		return nil, identity.ErrSetupRequired
	}
	signedIn, err := auth.Authenticate(ctx, auth.Config{State: db, ServerEndpoint: o.Server, HTTPClient: o.HTTPClient})
	if err != nil {
		return nil, err
	}
	person, err := signedIn.Authority.IdentityContext(ctx)
	if err != nil {
		return nil, err
	}
	selection := team.NewSession(nil, profile, signedIn, person, team.Options{ProjectTeam: o.ProjectTeam})
	current, err := selection.CurrentWithDomains(ctx)
	if err != nil {
		return nil, err
	}
	domain, err := current.ReadyDomain("")
	if err != nil {
		return nil, err
	}
	namespace, _ := current.Namespace(domain)
	return identity.EnsureSDKNamespace(ctx, profile, signedIn.Control, native, a, current.Team().Id, domain.Id, namespace, o.ProjectTeam == "")
}
