package relay

import (
	"context"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
)

type OperationObserver interface {
	ObserveOperationContext(context.Context, observability.ServerOperation, error, time.Duration)
}

type ForwardingObserver interface {
	OperationObserver
	RelayByteObservers() (toPublisher, toVisitor func(int64))
	ObserveRelayTransfer(int64, int64, error)
	ObserveRelayPeerTransfer(int64, int64, error)
}

type ConnectorDeliveryObserver interface {
	ObserveRelayConnectorOperation(observability.ConnectorDeliveryOperation, error, time.Duration)
	AddRelayConnectorSessions(bool, int)
	AddRelayConnectorReservations(int)
	ObserveRelayConnectorCapacityRejection(string)
	ObserveRelayConnectorPacket(bool, int, error)
}

func startOperation(ctx context.Context, observer OperationObserver, operation observability.ServerOperation) func(error) {
	if observer == nil {
		return func(error) {}
	}
	started := time.Now()
	return func(err error) {
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		observer.ObserveOperationContext(ctx, operation, err, time.Since(started))
	}
}
