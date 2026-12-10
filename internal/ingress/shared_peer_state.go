package ingress

import (
	"context"
	"slices"
	"time"

	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// ServicePeerState is an owned, validated routing observation. it authenticates
// carrier setup, never visitor policy or a target connection.
type ServicePeerState struct {
	ServiceID, RunID, Hostname string
	RunNumber                  uint64
	Ingress                    tunnelv1.PublicServiceAdmission
	Authority                  tunnelv1.VisitorSourceAuthority
	Key                        [32]byte
	Until                      time.Time
	Relays                     []ingressv1.ServiceRelay
}

func (ServicePeerState) String() string   { return "ingress peer routing state" }
func (ServicePeerState) GoString() string { return "ingress peer routing state" }

func (r *ServiceRouting) PeerState(ctx context.Context, run, ingressRun string) (ServicePeerState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		route := r.runs[run]
		now := time.Now()
		if r.closed || r.lease.IngressRunId != "" && r.lease.IngressRunId != ingressRun {
			return ServicePeerState{}, ErrServiceAdmission
		}
		if ctx.Err() != nil {
			return ServicePeerState{}, context.Cause(ctx)
		}
		if route != nil && r.lease.IngressRunId == ingressRun && r.validUntil.After(now) && route.until.After(now) {
			authority := route.source
			authority.MAC = slices.Clone(authority.MAC)
			return ServicePeerState{ServiceID: route.run.ServiceId, RunID: route.run.ServiceRunId, RunNumber: uint64(route.run.RunNumber), Hostname: route.run.Hostname,
				Ingress:   tunnelv1.PublicServiceAdmission{IngressID: r.lease.IngressId, IngressRunID: r.lease.IngressRunId, IngressLeaseRevision: uint64(r.lease.IngressLeaseRevision)},
				Authority: authority, Key: route.sourceKey, Until: privateMinTime(route.until, r.validUntil), Relays: slices.Clone(route.run.ConnectedRelays)}, nil
		}
		updated := r.updated
		r.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-r.done:
		case <-updated:
		}
		r.mu.Lock()
	}
}
