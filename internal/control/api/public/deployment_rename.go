package public

import (
	"net/http"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func (h *handler) RenameDeploymentNamespace(w http.ResponseWriter, r *http.Request, project, deployment string) {
	w.Header().Set("Cache-Control", "no-store")
	var body controlv1.RenameDeploymentNamespaceRequest
	if decodeJSON(w, r, &body) != nil {
		writeProblem(w, http.StatusBadRequest, controlv1.InvalidRequest, "invalid deployment DNS namespace rename")
		return
	}
	actor, ok := h.projectManager(w, r, body.TeamId)
	if !ok {
		return
	}
	store := h.dependencies.Deployments
	if store == nil {
		writeProblem(w, http.StatusServiceUnavailable, controlv1.Unavailable, "deployment DNS namespace rename is unavailable")
		return
	}
	result, err := store.RenameDeploymentNamespace(r.Context(), controlstate.RenameDeploymentNamespaceRequest{TeamID: body.TeamId, ProjectKey: project, Deployment: deployment, NamespaceLabel: body.NamespaceLabel, ExpectedRevision: body.ExpectedRevision, IdempotencyKey: body.IdempotencyKey, ActorID: actor, DNSAutomation: h.config.DNSAutomation, Now: time.Now()})
	if err != nil {
		projectConfigurationProblem(r.Context(), w, "rename deployment DNS namespace", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *handler) RenameDeployment(w http.ResponseWriter, r *http.Request, project, deployment string) {
	w.Header().Set("Cache-Control", "no-store")
	var body controlv1.RenameDeploymentRequest
	if decodeJSON(w, r, &body) != nil {
		writeProblem(w, http.StatusBadRequest, controlv1.InvalidRequest, "invalid deployment rename")
		return
	}
	actor, ok := h.projectManager(w, r, body.TeamId)
	if !ok {
		return
	}
	store := h.dependencies.Deployments
	if store == nil {
		writeProblem(w, http.StatusServiceUnavailable, controlv1.Unavailable, "deployment rename is unavailable")
		return
	}
	result, err := store.RenameDeployment(r.Context(), body.TeamId, project, deployment, body.Name, actor, body.ExpectedRevision, time.Now())
	if err != nil {
		projectConfigurationProblem(r.Context(), w, "rename deployment", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
