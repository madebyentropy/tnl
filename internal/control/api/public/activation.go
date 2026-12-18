package public

import (
	"net/http"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// selection is the only visitor operation that can wake a publisher. dispatch
// only a committed demand, never a storage failure containing one.
func (h *handler) publisherSelectionProblem(w http.ResponseWriter, r *http.Request, err error) bool {
	w.Header().Set("Cache-Control", "no-store")
	switch problem := err.(type) {
	case *controlstate.MicroVMDemand:
		if problem.LauncherARN != "" {
			if !h.acceptingNewWork(r.Context(), w) {
				return true
			}
			if h.config.DispatchMicroVM == nil || h.config.DispatchMicroVM(r.Context(), *problem) != nil {
				writeProblem(w, 503, controlv1.PublisherUnavailable, "could not confirm publisher state with the integration")
				return true
			}
		}
	default:
		switch err {
		case controlstate.ErrPublisherCapacity:
			writeProblem(w, 503, controlv1.PublisherCapacity, "publisher has no free streams")
			return true
		case controlstate.ErrLaunchUnknown, controlstate.ErrPublisherUnavailable:
			writeProblem(w, 503, controlv1.PublisherUnavailable, err.Error())
			return true
		case controlstate.ErrPublisherStarting:
		default:
			return false
		}
	}
	w.Header().Set("Retry-After", "1")
	writeProblem(w, 503, controlv1.PublisherStarting, "waiting for the publisher to become ready")
	return true
}
