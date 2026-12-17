package state

import (
	"context"
	"net/netip"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/ippolicy"
	"github.com/madebyentropy/tnl/internal/policy/serviceendpoint"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type HTTPActivationTarget struct {
	ServiceID, AssignmentID, Hostname string
	EndpointRevision                  int64
}

type OnDemandHTTPService struct {
	Target HTTPActivationTarget
	IP     *controlv1.VisitorPolicyIP
}

// RequestHTTPActivation records demand for an exact public hostname. this
// grants no visitor permission: the publisher still authenticates the request.
func (d *Database) RequestHTTPActivation(ctx context.Context, lease IngressLeaseIdentity, target HTTPActivationTarget, source netip.Addr, now time.Time) (_ *MicroVMDemand, retErr error) {
	clock := newAuthorizationClock(now)
	address, err := ippolicy.NormalizeAddress(source)
	if err != nil || validateIngressLeaseIdentity(lease) != nil ||
		!opaqueid.Valid(target.ServiceID, opaqueid.ServicePrefix) || !opaqueid.Valid(target.AssignmentID, opaqueid.IntegrationAssignmentPrefix) ||
		target.EndpointRevision < 1 || !serviceendpoint.Valid("http", target.Hostname, 443, true) {
		return nil, ErrServiceAccess
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(ctx, tx, "request public HTTP publisher", &retErr)()
	if err := lockServiceOwner(ctx, tx, target.ServiceID); err != nil {
		return nil, err
	}
	// share the service guard through commit. only the assignment needs an
	// exclusive lock; check the requesting lease after any wait for it.
	var pool string
	err = tx.QueryRow(ctx, `SELECT s.ingress_pool_id FROM control.services s
		WHERE s.id=$1 AND s.certificate_hostname=$2 AND s.endpoint_revision=$3
		AND s.enabled AND s.deleted_at IS NULL AND s.public AND s.protocol='http' AND s.service_port=443
		AND s.expires_at IS NULL AND EXISTS (
			SELECT 1 FROM control.service_endpoints e WHERE e.service_id=s.id AND e.hostname=s.certificate_hostname
			AND e.domain_id=s.domain_id AND e.ingress_pool_id=s.ingress_pool_id AND e.public AND e.retired_at IS NULL)
		FOR SHARE OF s`, target.ServiceID, target.Hostname, target.EndpointRevision).Scan(&pool)
	if err != nil {
		return nil, publisherLookupError(err, ErrServiceAccess)
	}
	q := controlstatedb.New(tx)
	if _, err := d.serviceHTTPSourcePolicy(ctx, q, target.ServiceID, address); err != nil {
		return nil, err
	}
	demand, err := requestMicroVM(ctx, tx, target.ServiceID, clock, func(assignment string) error {
		if assignment != target.AssignmentID {
			return ErrServiceAccess
		}
		var expires time.Time
		err := tx.QueryRow(ctx, `SELECT LEAST(lease_expires_at,serving_until) FROM control.ingress_leases
			WHERE ingress_id=$1 AND ingress_run_id=$2 AND ingress_lease_revision=$3
			AND ingress_pool_id=$4 AND https AND NOT draining FOR SHARE`,
			lease.IngressID, lease.IngressRunID, int64(lease.IngressLeaseRevision), pool).Scan(&expires)
		if err != nil {
			return publisherLookupError(err, ErrIngressLeaseStale)
		}
		if !expires.After(clock.current()) {
			return ErrIngressLeaseStale
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return demand, nil
}
