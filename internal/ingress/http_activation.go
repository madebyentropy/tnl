package ingress

import (
	"context"
	"net/netip"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/ippolicy"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

type httpActivation struct {
	target ingressv1.HTTPActivationTarget
	ip     *ippolicy.Policy
}

func activationTargets(entries *[]ingressv1.OnDemandHTTPService, runs map[string]*serviceRoute) (map[string]httpActivation, error) {
	if entries == nil || len(*entries) == 0 {
		return nil, nil
	}
	targets := make(map[string]httpActivation, len(*entries))
	for _, entry := range *entries {
		target := entry.Target
		if !opaqueid.Valid(target.ServiceId, opaqueid.ServicePrefix) || !opaqueid.Valid(target.AssignmentId, opaqueid.IntegrationAssignmentPrefix) ||
			!serviceendpoint.Valid("http", target.Hostname, 443, true) || target.EndpointRevision < 1 || targets[target.Hostname].target.ServiceId != "" {
			return nil, ErrServiceAdmission
		}
		ip, err := routingIP(entry.Ip)
		if err != nil {
			return nil, err
		}
		targets[target.Hostname] = httpActivation{target: target, ip: ip}
	}
	for _, route := range runs {
		run := route.run
		if run.RunHostname != nil && targets[*run.RunHostname].target.ServiceId != "" {
			return nil, ErrServiceAdmission
		}
		if entry, ok := targets[run.Hostname]; ok && (run.ServiceId != entry.target.ServiceId || run.EndpointRevision != entry.target.EndpointRevision || run.Protocol != "http") {
			return nil, ErrServiceAdmission
		}
	}
	return targets, nil
}

// a fresh miss is final unless control advertised this exact hostname. after
// requesting compute, borrow candidates only from a snapshot that still names
// the same assignment and endpoint. never hold the routing lock during I/O.
func (r *ServiceRouting) waitForEndpoint(ctx, cold context.Context, hostname string, lease ingressv1.IngressLease, source netip.Addr, activate func(ingressv1.HTTPActivationTarget) (bool, error)) ([]*serviceRoute, error) {
	entered := time.Now()
	var requested ingressv1.HTTPActivationTarget
	var recheck time.Time
	for {
		r.mu.Lock()
		now := time.Now()
		stopped := r.closed || lease.Draining || !lease.ServingUntil.After(now) ||
			r.lease.IngressLeaseRevision != 0 && !samePrivateLease(r.lease, lease)
		fresh := !r.startedAt.Before(entered)
		updated := r.updated
		var runs []*serviceRoute
		var activation httpActivation
		if r.validUntil.After(now) {
			runs = r.endpoints[serviceEndpoint{hostname: hostname, port: 443}]
			activation = r.onDemand[hostname]
		}
		r.mu.Unlock()
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		if stopped || requested.ServiceId != "" && activation.target != requested {
			return nil, ErrServiceAdmission
		}
		if activation.ip != nil && !activation.ip.Allows(source) {
			return nil, ErrServiceAdmission
		}
		for _, route := range runs {
			if err := context.Cause(ctx); err != nil {
				return nil, err
			}
			if route.hostnameUntil(hostname).After(now) {
				return runs, nil
			}
		}
		if activation.target.ServiceId != "" && (requested.ServiceId == "" || !recheck.IsZero() && !now.Before(recheck)) {
			requested = activation.target
			draining, err := activate(requested)
			if err != nil {
				return nil, err
			}
			ctx = cold
			// only a draining publisher failed to record this service's
			// demand. wait for a refresh and retry at most once per second.
			recheck = time.Time{}
			if draining {
				recheck = time.Now().Add(time.Second)
			}
			continue
		}
		if requested.ServiceId == "" && fresh {
			return nil, ErrServiceAdmission
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-updated:
		}
	}
}
