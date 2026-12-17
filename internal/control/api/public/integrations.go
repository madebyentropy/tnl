package public

import (
	"context"
	"net/http"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// the team API can review and approve an installation. only a provider
// verifier can record the installation or attest a publisher.
type IntegrationStore interface {
	CreateIntegration(context.Context, string, string, state.IntegrationSpec, time.Time) (state.Integration, error)
	ListIntegrations(context.Context, string, string, string, time.Time) (state.IntegrationPage, error)
	ListIntegrationPublishers(context.Context, string, string, string, string, time.Time) (controlv1.IntegrationPublisherPage, error)
	GetIntegrationSetup(context.Context, string, string, string, time.Time) (state.VerifiedInstallation, error)
	ApproveIntegration(context.Context, string, string, string, time.Time) (state.Integration, error)
	SetIntegrationUse(context.Context, string, string, string, string, bool, time.Time) error
	RenameIntegration(context.Context, string, string, string, string, time.Time) error
	RemoveIntegration(context.Context, string, string, string, time.Time) error
}

func (h *handler) integrationMember(w http.ResponseWriter, r *http.Request, team string) (string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := h.authorizeReads(w, r)
	if !ok {
		return "", false
	}
	if _, ok = p.teamIDs[team]; !ok {
		writeProblem(w, 404, controlv1.NotFound, "team not found")
		return "", false
	}
	if h.dependencies.Integrations == nil {
		writeProblem(w, 503, controlv1.Unavailable, "integrations are unavailable")
		return "", false
	}
	return p.identityID, true
}

func integrationProblem(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case failure.OnlyAny(err, state.ErrServiceAccess, state.ErrServiceManagerRequired, state.ErrAuthorityAccess):
		writeProblem(w, 403, controlv1.Forbidden, "check team permissions and the current integration or setup reference")
	case failure.Only(err, state.ErrProjectConfigurationInvalid):
		writeProblem(w, 400, controlv1.InvalidRequest, "check the integration name, provider and compute settings")
	case failure.Only(err, state.ErrDiscoveryCursor):
		writeProblem(w, 400, controlv1.InvalidRequest, "invalid integration cursor")
	case failure.Only(err, state.ErrIntegrationInUse):
		writeProblem(w, 409, controlv1.Conflict, "reassign or remove the environments using this integration first")
	case failure.Only(err, state.ErrServiceConflict):
		writeProblem(w, 409, controlv1.Conflict, "this integration name or installation is already in use")
	default:
		writeControlStateProblem(r.Context(), w, "manage integration", err)
	}
}

func integrationSpec(s state.IntegrationSpec) controlv1.IntegrationSpec {
	return controlv1.IntegrationSpec{Name: s.Name, Provider: controlv1.IntegrationSpecProvider(s.Provider),
		Compute: controlv1.IntegrationSpecCompute(s.Compute), AccountId: s.AccountID, Region: s.Region}
}

func integrationRecord(i state.Integration) controlv1.Integration {
	return controlv1.Integration{Spec: integrationSpec(i.IntegrationSpec), TeamId: i.TeamID, IntegrationId: i.ID, Paired: i.Paired, CanUse: i.CanUse}
}

func (h *handler) CreateIntegration(w http.ResponseWriter, r *http.Request, params controlv1.CreateIntegrationParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	var body controlv1.CreateIntegrationJSONRequestBody
	if decodeJSON(w, r, &body) != nil {
		writeProblem(w, 400, controlv1.InvalidRequest, "invalid integration settings")
		return
	}
	spec := state.IntegrationSpec{Name: body.Name, Provider: string(body.Provider), Compute: string(body.Compute), AccountID: body.AccountId, Region: body.Region}
	i, err := h.dependencies.Integrations.CreateIntegration(r.Context(), params.TeamId, actor, spec, time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	writeJSON(w, 201, integrationRecord(i))
}

func (h *handler) ListIntegrations(w http.ResponseWriter, r *http.Request, params controlv1.ListIntegrationsParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	page, err := h.dependencies.Integrations.ListIntegrations(r.Context(), params.TeamId, actor, optionalServiceString(params.Cursor), time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	result := controlv1.IntegrationPage{Integrations: make([]controlv1.Integration, len(page.Integrations))}
	for idx, i := range page.Integrations {
		result.Integrations[idx] = integrationRecord(i)
	}
	if page.NextCursor != "" {
		result.NextCursor = &page.NextCursor
	}
	writeJSON(w, 200, result)
}

func (h *handler) ListIntegrationPublishers(w http.ResponseWriter, r *http.Request, id string, params controlv1.ListIntegrationPublishersParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	page, err := h.dependencies.Integrations.ListIntegrationPublishers(r.Context(), params.TeamId, actor, id, optionalServiceString(params.Cursor), time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	writeJSON(w, 200, page)
}

func (h *handler) GetIntegrationSetup(w http.ResponseWriter, r *http.Request, reference string, params controlv1.GetIntegrationSetupParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	p, err := h.dependencies.Integrations.GetIntegrationSetup(r.Context(), params.TeamId, actor, reference, time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	result := controlv1.IntegrationSetup{Spec: integrationSpec(p.IntegrationSpec), ResourceId: p.ResourceID, RuntimeIdentity: p.RuntimeIdentity, ApproveBefore: p.ApproveBefore,
		ComputeResource: p.ComputeResource, RuntimeRoleId: p.RuntimeRoleID}
	if p.RequestedIntegrationID != "" {
		result.IntegrationId = &p.RequestedIntegrationID
	}
	if p.LauncherARN != "" {
		result.LauncherArn = &p.LauncherARN
	}
	writeJSON(w, 200, result)
}

func (h *handler) ApproveIntegration(w http.ResponseWriter, r *http.Request, reference string, params controlv1.ApproveIntegrationParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	if r.ContentLength != 0 {
		writeProblem(w, 400, controlv1.InvalidRequest, "approve the verified installation without a request body")
		return
	}
	i, err := h.dependencies.Integrations.ApproveIntegration(r.Context(), params.TeamId, actor, reference, time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	writeJSON(w, 200, integrationRecord(i))
}

func (h *handler) SetIntegrationUse(w http.ResponseWriter, r *http.Request, id string, params controlv1.SetIntegrationUseParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	var body struct {
		MembershipID string `json:"membership_id"`
		Allow        *bool  `json:"allow"`
	}
	if decodeJSON(w, r, &body) != nil || body.MembershipID == "" || body.Allow == nil {
		writeProblem(w, 400, controlv1.InvalidRequest, "supply a membership ID and whether to allow use")
		return
	}
	if err := h.dependencies.Integrations.SetIntegrationUse(r.Context(), params.TeamId, actor, id, body.MembershipID, *body.Allow, time.Now()); err != nil {
		integrationProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) RenameIntegration(w http.ResponseWriter, r *http.Request, id string, params controlv1.RenameIntegrationParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	var body controlv1.RenameIntegrationJSONRequestBody
	if decodeJSON(w, r, &body) != nil {
		writeProblem(w, 400, controlv1.InvalidRequest, "supply a new integration name")
		return
	}
	if err := h.dependencies.Integrations.RenameIntegration(r.Context(), params.TeamId, actor, id, body.Name, time.Now()); err != nil {
		integrationProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) RemoveIntegration(w http.ResponseWriter, r *http.Request, id string, params controlv1.RemoveIntegrationParams) {
	actor, ok := h.integrationMember(w, r, params.TeamId)
	if !ok {
		return
	}
	if err := h.dependencies.Integrations.RemoveIntegration(r.Context(), params.TeamId, actor, id, time.Now()); err != nil {
		integrationProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
