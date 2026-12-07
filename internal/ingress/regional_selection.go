package ingress

import (
	"context"
	"time"

	"github.com/madebyentropy/tnl/internal/region"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

// locality comes from control's connected-relay facts, not publisher preferences.
// local, absent, and unrecognized regions make no geographic claim.
func sameRoutingRegion(ingress, relay string) bool {
	if ingress != relay {
		return false
	}
	id, ok := region.Parse(ingress)
	return ok && id != region.Local && string(id) == ingress
}

// rotate each tier independently. rotating the whole pool before partitioning
// would favor the first local run after a long sequence of remote runs.
func regionalRunOrder(ctx context.Context, runs []*serviceRoute, ingress, hostname string, next uint64, now time.Time) ([]*serviceRoute, error) {
	var local, remote []*serviceRoute
	for _, run := range runs {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		near := false
		if prefersRegion(run.run) && run.hostnameUntil(hostname).After(now) {
			for _, relay := range run.run.ConnectedRelays {
				if relay.ServingUntil.After(now) && sameRoutingRegion(ingress, relay.Region) {
					near = true
					break
				}
			}
		}
		if near {
			local = append(local, run)
		} else {
			remote = append(remote, run)
		}
	}
	result := make([]*serviceRoute, 0, len(runs))
	result = appendRotated(result, local, next)
	return appendRotated(result, remote, next), nil
}

func prefersRegion(run ingressv1.IngressServiceRun) bool {
	return run.RegionalRouting == nil || *run.RegionalRouting
}

func appendRotated[T any](result, values []T, next uint64) []T {
	if len(values) == 0 {
		return result
	}
	first := int(next % uint64(len(values)))
	result = append(result, values[first:]...)
	return append(result, values[:first]...)
}

func regionalRelayOrder(relays []ingressv1.ServiceRelay, ingress string, regional bool, next uint64) []ingressv1.ServiceRelay {
	var local, remote []ingressv1.ServiceRelay
	for _, relay := range relays {
		if regional && sameRoutingRegion(ingress, relay.Region) {
			local = append(local, relay)
		} else {
			remote = append(remote, relay)
		}
	}
	result := make([]ingressv1.ServiceRelay, 0, len(relays))
	result = appendRotated(result, local, next)
	return appendRotated(result, remote, next)
}
