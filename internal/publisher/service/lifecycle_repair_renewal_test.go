package service

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type repairRenewalControl struct {
	*lifecycleControl
	muRepair sync.Mutex
	lost     bool
	attempts []time.Time
}

func (c *repairRenewalControl) HeartbeatServiceRun(ctx context.Context, service, run string, token credentials.ServiceRunToken, health controlv1.ServiceRunHeartbeat) (controlv1.ServiceRunState, error) {
	state, err := c.lifecycleControl.HeartbeatServiceRun(ctx, service, run, token, health)
	state.RenewAfterMs = 30_000
	c.muRepair.Lock()
	defer c.muRepair.Unlock()
	if !c.lost || err != nil {
		return state, err
	}
	c.attempts = append(c.attempts, time.Now())
	state.PublisherConnections[0].State = "closed"
	// control can confirm the live run before a restarted relay is available
	// for placement. a successful heartbeat is not a replacement assignment.
	if len(c.attempts) >= 3 {
		state.PublisherConnections[0].State = "assigned"
		state.PublisherConnections[0].ConnectionAssignmentRevision++
		state.PublisherConnections[0].PublisherConnectionId = "pc_bbbbbbbbbbbbbbbbbbbbbb"
	}
	return state, nil
}

type repairRenewalSlot struct {
	lost, closed chan struct{}
	once         sync.Once
}

func (s *repairRenewalSlot) Serve(ctx context.Context) error {
	select {
	case <-ctx.Done():
	case <-s.lost:
	}
	return nil
}
func (s *repairRenewalSlot) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}
func (*repairRenewalSlot) Drain(context.Context) error { return nil }
func (*repairRenewalSlot) Transport() tunnel.Transport { return tunnel.TransportWSS }

func TestServiceRunRepairRenewsUntilReplacementIsAvailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config, base := lifecycleFixture(t)
		control := &repairRenewalControl{lifecycleControl: base}
		config.Control, config.HeartbeatInterval = control, 0
		config.Connectivity.DisableDirect = true
		config.RelayQUIC, config.RelayWebSocket = muxsession.DisabledConnector{}, muxsession.DisabledConnector{}
		var mu sync.Mutex
		var slots [2][]*repairRenewalSlot
		var owner *Bound
		config.Connect = func(_ context.Context, bound *Bound, slot uint8, _ ConnectOptions) (SlotSession, error) {
			mu.Lock()
			defer mu.Unlock()
			if owner != nil && bound != owner {
				t.Error("repair replaced the service run owner")
			}
			owner = bound
			session := &repairRenewalSlot{lost: make(chan struct{}), closed: make(chan struct{})}
			slots[slot] = append(slots[slot], session)
			return session, nil
		}
		ready := make(chan struct{}, 2)
		config.Ready = func() error { ready <- struct{}{}; return nil }
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		done := make(chan error, 1)
		go func() { done <- Publish(ctx, config) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error("repair owner cleanup", err)
			}
			for _, sessions := range slots {
				for _, session := range sessions {
					select {
					case <-session.closed:
					default:
						t.Error("repair returned before joining its connection")
					}
				}
			}
		}()
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("publisher did not reach initial readiness")
		}
		synctest.Wait()
		control.muRepair.Lock()
		control.lost = true
		control.muRepair.Unlock()
		lostAt := time.Now()
		close(slots[0][0].lost)
		// every failure observation may wait up to the existing 1.5-second
		// jitter, but none may fall back to the 30-second healthy cadence.
		time.Sleep(5 * time.Second)
		synctest.Wait()
		control.muRepair.Lock()
		attempts := append([]time.Time(nil), control.attempts...)
		control.muRepair.Unlock()
		if len(attempts) < 3 {
			t.Fatal("successful renewal without placement stopped repair", len(attempts))
		}
		previous := lostAt
		for _, at := range attempts[:3] {
			if gap := at.Sub(previous); gap < 500*time.Millisecond || gap > 1500*time.Millisecond {
				t.Fatal("repair bypassed jitter or waited for the healthy cadence", gap)
			}
			previous = at
		}
		if len(slots[0]) != 2 || len(slots[1]) != 1 {
			t.Fatal("repair reclaimed a used assignment or replaced its survivor", len(slots[0]), len(slots[1]))
		}
		select {
		case <-slots[1][0].closed:
			t.Fatal("repair closed the surviving publisher connection")
		case <-ready:
			t.Fatal("repair repeated initial publication readiness")
		default:
		}
		before := len(attempts)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		control.muRepair.Lock()
		after := len(control.attempts)
		control.muRepair.Unlock()
		// a renewal already scheduled while connection setup finished can run
		// once; successful restoration must then resume the healthy cadence.
		if after > before+1 {
			t.Fatal("restored connections retained the repair renewal loop", before, after)
		}
	})
}
