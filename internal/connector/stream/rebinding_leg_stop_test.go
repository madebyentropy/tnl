package stream

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// the old leg has entered physical cleanup when its coordinator starts rebinding.
// no replacement dial or renewal has entered; that local stop must not become a
// synthetic authority failure in the retained owner's eventual cleanup result.
func TestConnectorRebindingStopsOldReconnectBeforeReplacement(t *testing.T) {
	for _, kind := range []string{"binding stop", "binding publication", "independent close failure", "live authority expiry"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				budget, finish := context.WithTimeout(t.Context(), 5*time.Second)
				defer finish()
				p, _ := pendingRetryOwner(t, budget)
				p.rebind, p.recoveryState = nil, connectorBindingReady
				p.bindingCtx, p.bindingCancel = context.WithCancel(p.packetCtx)
				defer p.bindingCancel()
				entered, release := make(chan struct{}), make(chan struct{})
				releaseClose := sync.OnceFunc(func() { close(release) })
				defer releaseClose()
				independent := errors.New("old carrier close failed independently")
				script := legRetryScript{response: tunnelv1.HelloAccepted, closeEntered: entered, closeRelease: release}
				if kind == "independent close failure" {
					script.closeErr = independent
				}
				raw := newLegRetrySession(t, budget, p.pair, 0, script)
				var calls [2]atomic.Int32
				leg, err := dialConnectorLeg(budget, p.packetCtx,
					legRetryConfig("quic", raw, muxsession.ErrConnectorDisabled, &calls),
					p.signer, p.pair, [32]byte{1}, 0, nil, tunnelv1.ConnectorHandoffID{1})
				if err != nil {
					t.Fatal(err)
				}
				assertLegRetryHello(t, budget, raw)
				defer func() { releaseClose(); _ = leg.Close() }()
				p.paths[0] = connectorPath{leg: leg, carrier: peer.NewCarrierSlot()}
				defer p.paths[0].carrier.Close()
				var replacements atomic.Int32
				p.config.RelayQUIC = muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
					replacements.Add(1)
					return nil, errors.New("stopped binding started a replacement")
				})
				p.config.RelayWebSocket = p.config.RelayQUIC
				type result struct {
					disposition reconnectDisposition
					err         error
				}
				done := make(chan result, 1)
				go func() {
					disposition, err := p.reconnectLeg(p.bindingCtx, 0, leg)
					done <- result{disposition, err}
				}()
				<-entered
				if kind == "live authority expiry" {
					p.run.ValidUntil = time.Now().Add(-time.Second)
				} else if kind == "binding publication" {
					cancelEntered, cancelRelease, recoveryDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
					releaseCancel := sync.OnceFunc(func() { close(cancelRelease) })
					stopBinding := p.bindingCancel
					p.bindingCancel = func() {
						close(cancelEntered)
						<-cancelRelease
						stopBinding()
					}
					defer func() { releaseCancel(); <-recoveryDone }()
					go func() { p.requestRecovery(connectorRebinding); close(recoveryDone) }()
					<-cancelEntered
					if p.mu.TryLock() {
						state, cause := p.recoveryState, context.Cause(p.bindingCtx)
						p.mu.Unlock()
						t.Fatal("reconnect could observe an unfinished binding transition", state, cause)
					}
					releaseCancel()
					<-recoveryDone
				} else {
					p.requestRecovery(connectorRebinding)
					if context.Cause(p.ctx) != nil || context.Cause(p.bindingCtx) != context.Canceled {
						t.Fatal("rebinding did not stop only the previous binding")
					}
				}
				until, runUntil, permissionUntil := p.until, p.run.ValidUntil, p.permission.ExpiresAt
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("old reconnect returned before joining its physical close")
				default:
				}
				releaseClose()
				got := <-done
				if kind == "live authority expiry" {
					// later binding cancellation cannot erase a live guard's
					// already-returned independent authority failure.
					p.bindingCancel()
				}
				p.recordLegRecoveryFailure(got.err, context.Cause(p.bindingCtx))
				if replacements.Load() != 0 || raw.closes.Load() != 1 ||
					!p.until.Equal(until) || !p.run.ValidUntil.Equal(runUntil) || !p.permission.ExpiresAt.Equal(permissionUntil) {
					t.Fatal("binding stop changed replacement work, physical cleanup, or authority")
				}
				if kind == "live authority expiry" {
					if got.disposition != retirePath || !errors.Is(p.useErr, ErrServiceConnection) {
						t.Fatal("later cancellation hid an earlier live authority failure", got.err, p.useErr)
					}
				} else if kind == "independent close failure" {
					if got.disposition != terminateConnection || !errors.Is(p.useErr, independent) {
						t.Fatal("rebinding hid an independent physical failure", got.err, p.useErr)
					}
				} else if got.disposition != retirePath || p.useErr != nil {
					t.Fatal("coordinator's binding stop became failed owner cleanup", got.err, p.useErr)
				}
			})
		})
	}
}

func TestConnectorRebindingJoinsConcurrentStaleHello(t *testing.T) {
	for _, kind := range []string{"stale reply", "capacity reply", "independent hello failure", "independent close failure", "received denial", "caller stop"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				budget, finish := context.WithTimeout(t.Context(), 5*time.Second)
				defer finish()
				p, _ := pendingRetryOwner(t, budget)
				p.rebind, p.recoveryState = nil, connectorBindingReady
				p.bindingCtx, p.bindingCancel = context.WithCancel(p.packetCtx)
				defer p.bindingCancel()
				raw := newLegRetrySession(t, budget, p.pair, 0, legRetryScript{response: tunnelv1.HelloAccepted})
				var calls [2]atomic.Int32
				previous, err := dialConnectorLeg(budget, p.packetCtx,
					legRetryConfig("quic", raw, muxsession.ErrConnectorDisabled, &calls),
					p.signer, p.pair, [32]byte{1}, 0, nil, tunnelv1.ConnectorHandoffID{1})
				if err != nil {
					t.Fatal(err)
				}
				defer previous.Close()
				if err := previous.session.Close(); err != nil {
					t.Fatal(err)
				}
				p.paths[0] = connectorPath{leg: previous, carrier: peer.NewCarrierSlot(), inspected: true}
				defer p.paths[0].carrier.Close()
				closeEntered, closeRelease := make(chan struct{}), make(chan struct{})
				releaseClose := sync.OnceFunc(func() { close(closeRelease) })
				defer releaseClose()
				script := legRetryScript{response: tunnelv1.Error, code: tunnelv1.StaleNetworkBinding,
					closeEntered: closeEntered, closeRelease: closeRelease}
				independent := errors.New("independent old binding failure")
				if kind == "independent close failure" {
					script.closeErr = independent
				}
				if kind == "received denial" {
					script.code = tunnelv1.Unauthenticated
				}
				if kind == "capacity reply" {
					script.code = tunnelv1.CapacityExceeded
				}
				stale := newLegRetrySession(t, budget, p.pair, 0, script)
				gate := &fixtureTLSGate{entered: make(chan struct{}), release: make(chan struct{})}
				releaseHello := sync.OnceFunc(func() { close(gate.release) })
				defer releaseHello()
				alternate := legRetryScript{response: tunnelv1.HelloAccepted, helloGate: gate}
				if kind == "independent hello failure" {
					alternate.readErr = independent
				}
				interrupted := newLegRetrySession(t, budget, p.pair, 0, alternate)
				p.config.RelayQUIC = muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
					return stale, nil
				})
				p.config.RelayWebSocket = muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
					return interrupted, nil
				})
				done := make(chan struct{})
				go func() { defer close(done); p.maintainLeg(0) }()
				<-closeEntered
				<-gate.entered
				// a sibling has already selected rebinding while this old leg joins a
				// received reply and a locally interrupted alternate hello.
				until, prepared := p.until, p.preparedUntil
				p.requestRecovery(connectorRebinding)
				if kind == "caller stop" {
					p.cancel(context.Canceled)
				}
				releaseClose()
				synctest.Wait()
				p.mu.Lock()
				serving, cleanup, cause := p.servingErr, p.useErr, context.Cause(p.ctx)
				p.mu.Unlock()
				result := errors.Join(cause, serving, cleanup)
				switch kind {
				case "stale reply", "capacity reply":
					if result != nil {
						t.Error("handled binding replacement terminated its retained owner", result)
					}
				case "independent hello failure", "independent close failure":
					if cause == nil || !errors.Is(result, independent) {
						t.Error("binding replacement hid an independent failure", result)
					}
				case "received denial":
					var denied *tunnel.ProtocolError
					if cause == nil || !errors.As(result, &denied) || denied.Code != tunnelv1.Unauthenticated {
						t.Error("binding replacement hid a received authority denial", result)
					}
				case "caller stop":
					if cause != context.Canceled || cleanup == nil {
						t.Error("caller cancellation borrowed the coordinator's recovery decision", result)
					}
				}
				if p.until != until || p.preparedUntil != prepared || stale.closes.Load() != 1 || interrupted.closes.Load() != 1 {
					t.Error("binding replacement changed authority or failed to join old candidates")
				}
				p.cancel(context.Canceled)
				<-done
				releaseHello()
			})
		})
	}
}

func TestConnectorReplacedBindingPreservesDeadlineAndIndependentFailures(t *testing.T) {
	stale := &tunnel.ProtocolError{Code: tunnelv1.StaleNetworkBinding}
	capacity := &tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded}
	independent := errors.New("independent operation failure")
	for _, test := range []struct {
		name    string
		err     error
		cleanup error
		context error
		want    bool
	}{
		{name: "stale", err: stale, context: context.Canceled, want: true},
		{name: "stale with stop", err: errors.Join(stale, context.Canceled), context: context.Canceled, want: true},
		{name: "capacity with stop", err: errors.Join(capacity, context.Canceled), context: context.Canceled, want: true},
		{name: "capacity and timeout", err: errors.Join(capacity, context.DeadlineExceeded), context: context.Canceled},
		{name: "capacity and failed cleanup", err: capacity, cleanup: independent, context: context.Canceled},
		{name: "capacity and denial", err: errors.Join(capacity, &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}), context: context.Canceled},
		{name: "original deadline", err: errors.Join(stale, context.DeadlineExceeded), context: context.DeadlineExceeded},
		{name: "independent result", err: errors.Join(stale, independent), context: context.Canceled},
		{name: "typed close", err: &CleanupError{Err: stale}, context: context.Canceled},
		{name: "failed cleanup", err: stale, cleanup: independent, context: context.Canceled},
		{name: "cancellation without stale", err: context.Canceled, context: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			attempt := &connectorLegAttemptError{count: 1, context: test.context, cleanup: test.cleanup,
				candidates: [2]connectorCandidateFailure{{stage: connectorAttemptHello, cause: test.err}}}
			if attempt.replacedBinding(context.Canceled) != test.want {
				t.Fatal("binding replacement changed the operation's outcome", attempt)
			}
			if attempt.replacedBinding(context.DeadlineExceeded) {
				t.Fatal("an expired binding acquired coordinator-stop provenance")
			}
		})
	}
}
