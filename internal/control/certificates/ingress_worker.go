package certificates

import (
	"context"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

type IngressStore interface {
	PrepareIngressCertificateOrder(context.Context, string, time.Time, time.Duration) (bool, error)
	ClaimIngressCertificateOrderWork(context.Context, string, time.Time, time.Duration) (controlstate.InfrastructureCertificateOrderWork, bool, error)
	SaveIngressCertificateOrderWork(context.Context, controlstate.InfrastructureCertificateOrderWork, time.Time) (controlstate.InfrastructureCertificateOrderWork, error)
}

// ingress uses the same DNS-01 ACME state machine, not a second issuance engine.
// its store authorizes only exact ingress hostnames and owns separate work leases.
func NewIngressWorker(store IngressStore, config InfrastructureConfig) (*InfrastructureWorker, error) {
	if store == nil {
		return nil, errInfrastructureStoreRequired
	}
	return newInfrastructureWorker("ingress", ingressOrders{store}, config)
}

type ingressOrders struct{ IngressStore }

func (s ingressOrders) Prepare(ctx context.Context, account string, now time.Time, retry time.Duration) (bool, error) {
	return s.PrepareIngressCertificateOrder(ctx, account, now, retry)
}
func (s ingressOrders) Claim(ctx context.Context, worker string, now time.Time, lease time.Duration) (controlstate.InfrastructureCertificateOrderWork, bool, error) {
	return s.ClaimIngressCertificateOrderWork(ctx, worker, now, lease)
}
func (s ingressOrders) Save(ctx context.Context, work controlstate.InfrastructureCertificateOrderWork, now time.Time) (controlstate.InfrastructureCertificateOrderWork, error) {
	return s.SaveIngressCertificateOrderWork(ctx, work, now)
}
