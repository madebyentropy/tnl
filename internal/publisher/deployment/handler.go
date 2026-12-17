package deployment

import (
	"context"
	"errors"
	"net/http"

	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
)

// PrepareHandler lends an inline HTTP handler the same assignment and
// certificate store as a native app listener. release it after the run joins.
func (p *AppPublisher) PrepareHandler(ctx context.Context, name string, handler http.Handler) (AppService, error) {
	if handler == nil {
		return AppService{}, identity.ErrScope
	}
	app, err := p.Prepare(ctx, name)
	if err != nil {
		return AppService{}, err
	}
	endpoint := app.Service.Endpoint
	if endpoint == nil || !serviceendpoint.Valid("http", endpoint.Hostname, endpoint.Port, endpoint.Public) ||
		identity.MatchServiceDeclaration(app.Service, "http", nil) != nil {
		return AppService{}, errors.Join(identity.ErrScope, app.Release(ctx))
	}
	app.Config.Handler = handler
	app.Config.ShutdownContext = app.Authority
	return app, nil
}
