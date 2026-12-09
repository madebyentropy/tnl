package certificates

import (
	"context"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

type RelayStore interface {
	PrepareRelayCertificateOrder(context.Context, string, time.Time, time.Duration) (bool, error)
	ClaimRelayCertificateOrderWork(context.Context, string, time.Time, time.Duration) (controlstate.RelayCertificateOrderWork, bool, error)
	SaveRelayCertificateOrderWork(context.Context, controlstate.RelayCertificateOrderWork, time.Time) (controlstate.RelayCertificateOrderWork, error)
}

func NewRelayWorker(store RelayStore, config InfrastructureConfig) (*InfrastructureWorker, error) {
	if store == nil {
		return nil, errInfrastructureStoreRequired
	}
	return newInfrastructureWorker("relay", relayOrders{store}, config)
}

// role adapters bind the shared worker to the store that authorizes its names.
type relayOrders struct{ RelayStore }

func (s relayOrders) Prepare(ctx context.Context, account string, now time.Time, retry time.Duration) (bool, error) {
	return s.PrepareRelayCertificateOrder(ctx, account, now, retry)
}
func (s relayOrders) Claim(ctx context.Context, worker string, now time.Time, lease time.Duration) (controlstate.InfrastructureCertificateOrderWork, bool, error) {
	return s.ClaimRelayCertificateOrderWork(ctx, worker, now, lease)
}
func (s relayOrders) Save(ctx context.Context, work controlstate.InfrastructureCertificateOrderWork, now time.Time) (controlstate.InfrastructureCertificateOrderWork, error) {
	return s.SaveRelayCertificateOrderWork(ctx, work, now)
}
