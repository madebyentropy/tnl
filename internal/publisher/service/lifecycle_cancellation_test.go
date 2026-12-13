package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type canceledInitialHeartbeat struct {
	*lifecycleControl
	entered            chan struct{}
	operation, cleanup error
}

func (c canceledInitialHeartbeat) HeartbeatServiceRun(ctx context.Context, _, _ string, _ credentials.ServiceRunToken, _ controlv1.ServiceRunHeartbeat) (controlv1.ServiceRunState, error) {
	close(c.entered)
	<-ctx.Done()
	return controlv1.ServiceRunState{}, errors.Join(context.Cause(ctx), c.operation)
}

func (c canceledInitialHeartbeat) CloseServiceRun(ctx context.Context, service, run string, token credentials.ServiceRunToken) error {
	return errors.Join(c.lifecycleControl.CloseServiceRun(ctx, service, run, token), c.cleanup)
}

func TestInitialHeartbeatCancellationRetainsOnlyActualOperationAndCleanupFailures(t *testing.T) {
	for _, scenario := range []string{"canceled", "operation failure", "cleanup failure"} {
		t.Run(scenario, func(t *testing.T) {
			config, state := lifecycleFixture(t)
			cause := errors.New("independent lifecycle failure")
			control := canceledInitialHeartbeat{lifecycleControl: state, entered: make(chan struct{})}
			if scenario == "operation failure" {
				control.operation = cause
			}
			if scenario == "cleanup failure" {
				control.cleanup = cause
			}
			config.Control = control
			config.Connect = func(context.Context, *Bound, uint8, ConnectOptions) (SlotSession, error) {
				t.Error("canceled initial heartbeat started a relay worker")
				return nil, ErrPrivateStream
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Publish(ctx, config) }()
			select {
			case <-control.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("initial heartbeat did not start")
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrPrivateStream) {
					t.Fatal("cancellation invented an invalid-stream failure", err)
				}
				if scenario == "canceled" {
					if !failure.Only(err, context.Canceled) {
						t.Fatal("ordinary cancellation acquired a cleanup failure", err)
					}
				} else if !errors.Is(err, cause) {
					t.Fatal("cancellation hid an independent failure", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("canceled startup did not join cleanup")
			}
			if state.closes != 1 {
				t.Fatal("canceled startup did not close its exact started run", state.closes)
			}
		})
	}
}

func TestInitialPublisherAccessCancellationRetainsOnlyActualFailures(t *testing.T) {
	for _, independent := range []bool{false, true} {
		t.Run(map[bool]string{false: "canceled", true: "independent failure"}[independent], func(t *testing.T) {
			config, state := lifecycleFixture(t)
			entered := make(chan struct{})
			cause := errors.New("independent access failure")
			config.Access = func(ctx context.Context) (string, error) {
				close(entered)
				<-ctx.Done()
				if independent {
					return "", errors.Join(context.Cause(ctx), cause)
				}
				return "", context.Cause(ctx)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Publish(ctx, config) }()
			serviceHTTPAwait(t, entered)
			cancel()
			err := serviceHTTPAwait(t, done)
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrPrivateStream) {
				t.Fatal("access cancellation invented an invalid-stream failure", err)
			}
			if independent {
				if !errors.Is(err, cause) {
					t.Fatal("access cancellation hid an independent failure", err)
				}
			} else if !failure.Only(err, context.Canceled) {
				t.Fatal("ordinary access cancellation acquired another failure", err)
			}
			if state.prepares != 0 || state.binds != 0 || state.closes != 0 {
				t.Fatal("canceled access prepared, started, or closed a service run", state.prepares, state.binds, state.closes)
			}
		})
	}
}

type stoppedPeerWatchControl struct {
	*lifecycleControl
	release            <-chan struct{}
	operation, cleanup error
}

func (c stoppedPeerWatchControl) WaitPublisherRun(ctx context.Context, _ controlv1.PublisherWatchRun) (controlv1.PublisherWatchChange, error) {
	select {
	case <-c.release:
		return controlv1.PublisherWatchChange{}, c.operation
	case <-ctx.Done():
		return controlv1.PublisherWatchChange{}, context.Cause(ctx)
	}
}

func (c stoppedPeerWatchControl) CloseServiceRun(ctx context.Context, service, run string, token credentials.ServiceRunToken) error {
	return errors.Join(c.lifecycleControl.CloseServiceRun(ctx, service, run, token), c.cleanup)
}

func TestPeerWatchExitRetainsOnlyActualOperationAndCleanupFailures(t *testing.T) {
	for _, independent := range []bool{false, true} {
		t.Run(map[bool]string{false: "revoked", true: "independent cleanup failure"}[independent], func(t *testing.T) {
			config, state := lifecycleFixture(t)
			operation := errors.New("control denied the current service run")
			cleanup := errors.New("independent run cleanup failure")
			release := make(chan struct{})
			control := stoppedPeerWatchControl{lifecycleControl: state, release: release, operation: operation}
			if independent {
				control.cleanup = cleanup
			}
			config.Control = control
			var slots [2]*heldSlot
			config.Connect = func(_ context.Context, _ *Bound, slot uint8, _ ConnectOptions) (SlotSession, error) {
				session := &heldSlot{stopped: make(chan struct{})}
				slots[slot] = session
				return session, nil
			}
			config.Ready = func() error { close(release); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := Publish(ctx, config)
			if !errors.Is(err, operation) || errors.Is(err, ErrPrivateStream) {
				t.Fatal("peer watch exit lost its cause or invented an invalid-stream failure", err)
			}
			if independent {
				if !errors.Is(err, cleanup) || !failure.OnlyAny(err, operation, cleanup) {
					t.Fatal("peer watch exit lost an independent cleanup failure", err)
				}
			} else if !failure.Only(err, operation) {
				t.Fatal("peer watch exit acquired another failure", err)
			}
			for _, slot := range slots {
				if slot == nil {
					t.Fatal("peer watch exited before both relay workers started")
				}
				select {
				case <-slot.stopped:
				default:
					t.Fatal("peer watch exit did not join a relay worker")
				}
			}
			if state.closes != 1 || state.bad != nil {
				t.Fatal("peer watch exit did not close its exact service run", state.closes, state.bad)
			}
		})
	}
}
