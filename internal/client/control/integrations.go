package control

import (
	"context"
	"errors"
	"net/http"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// resolve names from the selected team's visible inventory. edits always use
// the returned immutable ID, even if the name is later reused.
func (c *Client) IntegrationInventory(ctx context.Context, team string) ([]controlv1.Integration, error) {
	params := controlv1.ListIntegrationsParams{TeamId: team}
	all := []controlv1.Integration{}
	seen := map[string]bool{}
	for {
		page, err := c.ListIntegrations(ctx, params)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Integrations...)
		if page.NextCursor == nil {
			return all, nil
		}
		if *page.NextCursor == "" || seen[*page.NextCursor] {
			return nil, errors.New("invalid integration page cursor")
		}
		seen[*page.NextCursor] = true
		params.Cursor = page.NextCursor
	}
}

func (c *Client) IntegrationByName(ctx context.Context, team, name string) (controlv1.Integration, error) {
	all, err := c.IntegrationInventory(ctx, team)
	if err != nil {
		return controlv1.Integration{}, err
	}
	for _, i := range all {
		if i.Spec.Name == name {
			return i, nil
		}
	}
	return controlv1.Integration{}, ErrNotFound
}

func (c *Client) ListIntegrations(ctx context.Context, params controlv1.ListIntegrationsParams) (controlv1.IntegrationPage, error) {
	return requestWithAccess[controlv1.IntegrationPage](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.ListIntegrations(ctx, &params, e...)
	})
}

func (c *Client) IntegrationPublishers(ctx context.Context, team, id string) ([]controlv1.IntegrationPublisherObservation, error) {
	params := controlv1.ListIntegrationPublishersParams{TeamId: team}
	all := []controlv1.IntegrationPublisherObservation{}
	seen := map[string]bool{}
	for {
		page, err := requestWithAccess[controlv1.IntegrationPublisherPage](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
			return c.api.ListIntegrationPublishers(ctx, id, &params, e...)
		})
		if err != nil {
			return nil, err
		}
		all = append(all, page.Publishers...)
		if page.NextCursor == nil {
			return all, nil
		}
		if *page.NextCursor == "" || seen[*page.NextCursor] {
			return nil, errors.New("invalid publisher page cursor")
		}
		seen[*page.NextCursor] = true
		params.Cursor = page.NextCursor
	}
}

func (c *Client) CreateIntegration(ctx context.Context, team string, spec controlv1.IntegrationSpec) (controlv1.Integration, error) {
	return requestWithAccess[controlv1.Integration](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.CreateIntegration(ctx, &controlv1.CreateIntegrationParams{TeamId: team}, spec, e...)
	})
}

func (c *Client) GetIntegrationSetup(ctx context.Context, team, reference string) (controlv1.IntegrationSetup, error) {
	return requestWithAccess[controlv1.IntegrationSetup](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.GetIntegrationSetup(ctx, reference, &controlv1.GetIntegrationSetupParams{TeamId: team}, e...)
	})
}

func (c *Client) ApproveIntegration(ctx context.Context, team, reference string) (controlv1.Integration, error) {
	return requestWithAccess[controlv1.Integration](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.ApproveIntegration(ctx, reference, &controlv1.ApproveIntegrationParams{TeamId: team}, e...)
	})
}

func (c *Client) RenameIntegration(ctx context.Context, team, id, name string) error {
	_, err := requestWithAccess[struct{}](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.RenameIntegration(ctx, id, &controlv1.RenameIntegrationParams{TeamId: team}, controlv1.RenameIntegrationJSONRequestBody{Name: name}, e...)
	})
	return err
}

func (c *Client) RemoveIntegration(ctx context.Context, team, id string) error {
	_, err := requestWithAccess[struct{}](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.RemoveIntegration(ctx, id, &controlv1.RemoveIntegrationParams{TeamId: team}, e...)
	})
	return err
}

func (c *Client) SetIntegrationUse(ctx context.Context, team, id, membership string, allow bool) error {
	_, err := requestWithAccess[struct{}](ctx, c, func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.SetIntegrationUse(ctx, id, &controlv1.SetIntegrationUseParams{TeamId: team}, controlv1.SetIntegrationUseJSONRequestBody{MembershipId: membership, Allow: allow}, e...)
	})
	return err
}

func (c *Client) ReportIntegrationInstallation(ctx context.Context, body controlv1.IntegrationInstallation) (controlv1.IntegrationReference, error) {
	return request[controlv1.IntegrationReference](ctx, c, "", func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.ReportIntegrationInstallation(ctx, body, e...)
	})
}

func (c *Client) RegisterIntegrationPublisher(ctx context.Context, body controlv1.IntegrationPublisherRequest) (controlv1.IntegrationPublisherLease, error) {
	return request[controlv1.IntegrationPublisherLease](ctx, c, "", func(ctx context.Context, e ...controlv1.RequestEditorFn) (*http.Response, error) {
		return c.api.RegisterIntegrationPublisher(ctx, body, e...)
	})
}

func (c *Client) GetAssignedEnvironment(ctx context.Context, token string, appOwned bool) (controlv1.AssignedEnvironment, error) {
	return requestWithTimeoutAndLimit[controlv1.AssignedEnvironment](ctx, c, c.timeout, token, 32<<20, func(ctx context.Context, editors ...controlv1.RequestEditorFn) (*http.Response, error) {
		params := controlv1.GetAssignedEnvironmentParams{}
		if appOwned {
			params.AppOwned = new(true)
		}
		return c.api.GetAssignedEnvironment(ctx, &params, editors...)
	})
}

func (c *Client) FinishPublisherActivation(ctx context.Context, token string) error {
	_, err := request[struct{}](ctx, c, token, c.api.FinishPublisherActivation)
	return err
}
