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
	return s.dispatchMicroVM != nil && s.acceptingNewWork != nil && s.acceptingNewWork()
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
	// an observation may confirm that the previous VM terminated. only a
	// second, fully authorized transaction can then allocate its replacement.
	for observed := false; ; observed = true {
		if !s.activationEnabled() || ctx.Err() != nil {
			return false, process.Denied()
		}
		demand, err := s.store.RequestHTTPActivation(ctx, lease, target, source, s.now())
		switch err {
		case controlstate.ErrPublisherStarting, controlstate.ErrPublisherUnavailable:
			// a live run may have become ready since the ingress snapshot.
			// wait for ordinary routing without launching another publisher.
			return false, nil
		case controlstate.ErrLaunchUnknown, controlstate.ErrPublisherCapacity, controlstate.ErrInsufficientRelayServices:
			return false, serverhttp.NewProblemError(http.StatusServiceUnavailable, "internal", "HTTP publisher is unavailable")
		case nil:
		default:
			return false, s.privateStateError(ctx, err)
		}
		if demand == nil || demand.AssignmentID != target.AssignmentID {
			return false, process.Denied()
		}
		if demand.LauncherARN == "" {
			// a draining VM cannot accept demand. a sibling's visitor may
			// own the observation that releases the slot for both services.
			return demand.Draining, nil
		}
		if !s.activationEnabled() || s.dispatchMicroVM(ctx, *demand) != nil {
			return false, serverhttp.NewProblemError(http.StatusServiceUnavailable, "internal", "could not confirm HTTP publisher activation")
		}
		if observed || demand.MicroVMID == "" {
			return demand.Draining, nil
		}
	}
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
