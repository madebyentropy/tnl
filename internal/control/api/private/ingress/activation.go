package ingress

import (
	"context"
	"net/http"

	"github.com/madebyentropy/tnl/internal/control/api/private/process"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

func (s *service) activationEnabled() bool {
	return s.dispatchPublisher != nil && s.acceptingNewWork != nil && s.acceptingNewWork()
}

func (s *service) RequestHTTPActivation(ctx context.Context, id string, body ingressv1.HTTPActivationRequest) (draining bool, err error) {
	if !process.Allowed(ctx, id, body.Lease.IngressRunId, "") || body.Lease.IngressId != id {
		return false, process.Denied()
	}
	lease, ok := ingressLeaseIdentity(id, body.Lease.IngressRunId, body.Lease.IngressLeaseRevision)
	source, sourceOK := privateSource(body.ObservedSourceIp)
	if !ok || !sourceOK {
		return false, serverhttp.NewProblemError(http.StatusBadRequest, "invalid_request", "invalid HTTP activation source")
	}
	target := controlstate.HTTPActivationTarget{
		ServiceID: body.Target.ServiceId, AssignmentID: body.Target.AssignmentId,
		Hostname: body.Target.Hostname, EndpointRevision: body.Target.EndpointRevision,
	}
	if !s.activationEnabled() || ctx.Err() != nil {
		return false, process.Denied()
	}
	demand, err := s.store.RequestHTTPActivation(ctx, lease, target, source, s.now())
	switch err {
	case controlstate.ErrPublisherStarting, controlstate.ErrPublisherUnavailable:
		// the last publisher may disconnect before ingress sees a route.
		// keep checking while the original visitor is still waiting.
		return true, nil
	case controlstate.ErrPublisherCapacity, controlstate.ErrInsufficientRelayServices:
		return false, serverhttp.NewProblemError(http.StatusServiceUnavailable, "internal", "HTTP publisher is unavailable")
	case nil:
	default:
		return false, s.privateStateError(ctx, err)
	}
	if demand == nil || demand.AssignmentID != target.AssignmentID || !s.activationEnabled() {
		return false, process.Denied()
	}
	if demand.LauncherARN != "" && s.dispatchPublisher(ctx, *demand) != nil {
		return false, serverhttp.NewProblemError(http.StatusServiceUnavailable, "internal", "could not confirm HTTP publisher activation")
	}
	// an idle scale-in can race the initial request. let ingress recheck
	// against current authority while the original visitor is still waiting.
	return true, nil
}

func (s generatedServer) RequestHTTPActivation(w http.ResponseWriter, r *http.Request, id ingressv1.IngressID) {
	var body ingressv1.HTTPActivationRequest
	if !serverhttp.DecodeJSON(w, r, &body) {
		return
	}
	draining, err := s.handler.service.RequestHTTPActivation(r.Context(), id, body)
	if s.handler.writeServiceError(w, r, err) {
		return
	}
	if draining {
		w.WriteHeader(http.StatusAccepted)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}
