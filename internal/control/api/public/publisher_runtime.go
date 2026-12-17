package public

import (
	"errors"
	"net"
	"net/http"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/policy/publisherprovenance"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func (h *handler) InspectPublisherRuntime(w http.ResponseWriter, r *http.Request, publisherID string) {
	h.publisherRuntime(w, r, publisherID, "inspect")
}

func (h *handler) StartPublisherRuntime(w http.ResponseWriter, r *http.Request, publisherID string) {
	h.publisherRuntime(w, r, publisherID, "start")
}

func (h *handler) RenewPublisherRuntime(w http.ResponseWriter, r *http.Request, publisherID string) {
	h.publisherRuntime(w, r, publisherID, "renew")
}

func (h *handler) StopPublisherRuntime(w http.ResponseWriter, r *http.Request, publisherID string) {
	h.publisherRuntime(w, r, publisherID, "stop")
}

func (h *handler) publisherRuntime(w http.ResponseWriter, r *http.Request, publisherID, action string) {
	w.Header().Set("Cache-Control", "no-store")
	store, ok := h.dependencies.PublisherRuntime, h.dependencies.PublisherRuntime != nil
	if !ok || h.config.ControlURL == "" {
		writeProblem(w, http.StatusServiceUnavailable, controlv1.Unavailable, "publisher runtime observation is unavailable")
		return
	}
	var b controlv1.PublisherRuntimeRequest
	if decodeJSONLimited(w, r, &b, 8192) != nil || b.PublisherIdentityId != publisherID || string(b.Action) != action || publisherprovenance.Validate(b.Deployment) != nil {
		writeProblem(w, http.StatusBadRequest, controlv1.InvalidRequest, "invalid publisher runtime request")
		return
	}
	if action == "start" && !h.acceptingNewWork(r.Context(), w) {
		return
	}
	// controlproxy replaces RemoteAddr only after trusted-peer validation. raw
	// forwarding headers are never source evidence at this handler boundary.
	source, _, _ := net.SplitHostPort(r.RemoteAddr)
	if b.Deployment != nil {
		publisherProblem(r.Context(), w, "observe publisher runtime", controlstate.ErrPublisherIdentity)
		return
	}
	result, err := store.PublisherRuntime(r.Context(), controlstate.PublisherRuntimeRequest{PublisherIdentityID: publisherID, ScopeID: b.ScopeId, ProcessRunID: b.ProcessRunId, Action: action, Assertion: b.Assertion, ExpectedEpoch: b.ExpectedEpoch, Audience: h.config.ControlURL + "/v1/publisher/runtimes/" + publisherID + "/" + action, SourceIP: source, Now: time.Now()})
	if errors.Is(err, controlstate.ErrPublisherRuntimeStale) {
		writeProblem(w, http.StatusConflict, controlv1.Conflict, "publisher runtime has been replaced or stopped")
		return
	}
	if err != nil {
		publisherProblem(r.Context(), w, "observe publisher runtime", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func runtimeResponse(s *controlstate.PublisherRuntimeStatus) *controlv1.PublisherRuntimeStatus {
	if s == nil {
		return nil
	}
	return &controlv1.PublisherRuntimeStatus{PublisherIdentityId: s.PublisherIdentityID, TeamId: s.TeamID, ProcessRunId: s.ProcessRunID, Epoch: s.Epoch, Evidence: controlv1.PublisherRuntimeStatusEvidence(s.Evidence), AddressFamily: controlv1.PublisherRuntimeStatusAddressFamily(s.AddressFamily), StartedAt: s.StartedAt, ObservedAt: s.ObservedAt, LastSeenAt: s.LastSeenAt, LeaseExpiresAt: s.LeaseExpiresAt, StoppedAt: s.StoppedAt, Active: s.Active}
}
