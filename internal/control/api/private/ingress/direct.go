package ingress

import (
	"context"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
)

type DirectConfig struct {
	DispatchPublisher func(context.Context, controlstate.PublisherDemand) error
	AcceptingNewWork  func() bool
	Store             Store
	LeaseDuration     time.Duration
	Now               func() time.Time
	Report            func(error)
}

// DirectClient executes private ingress operations in-process for standalone.
type DirectClient struct{ *service }

func NewDirectClient(config DirectConfig) (*DirectClient, error) {
	service, err := newService(config)
	if err != nil {
		return nil, err
	}
	return &DirectClient{service: service}, nil
}
