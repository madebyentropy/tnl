package stream

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestConnectorHelloStopRetainsIndependentCandidateAndCleanup(t *testing.T) {
	for _, kind := range []string{"owned hello stop", "disabled alternate", "untyped disabled alternate", "disabled with independent failure", "independent connect failure", "independent read failure", "independent close failure", "typed canceled close"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				budget, finish := context.WithTimeout(t.Context(), 5*time.Second)
				defer finish()
				p, op := pendingRetryOwner(t, budget)
				call, stop := context.WithTimeout(p.ctx, 2*time.Second)
				defer stop()
				gate := &fixtureTLSGate{entered: make(chan struct{}), release: make(chan struct{})}
				releaseReply := sync.OnceFunc(func() { close(gate.release) })
				defer releaseReply()
				closeEntered, closeRelease := make(chan struct{}), make(chan struct{})
				releaseClose := sync.OnceFunc(func() { close(closeRelease) })
				defer releaseClose()
				independent := errors.New("candidate failed independently before the owner stop")
				if kind == "untyped disabled alternate" {
					independent = errors.New("transport disabled by private runtime workload")
				}
				script := legRetryScript{response: tunnelv1.HelloAccepted, helloGate: gate,
					closeEntered: closeEntered, closeRelease: closeRelease}
				switch kind {
				case "independent read failure":
					script.readErr = independent
				case "independent close failure":
					script.closeErr = independent
				case "typed canceled close":
					script.closeErr = &CleanupError{Err: context.Canceled}
				}
				session := newLegRetrySession(t, budget, op.pair, 0, script)
				var calls [2]atomic.Int32
				config := Config{
					RelayQUIC: muxsession.ConnectorFunc(func(ctx context.Context, _ muxsession.Endpoint) (muxsession.Session, error) {
						calls[0].Add(1)
						if kind == "independent connect failure" || kind == "untyped disabled alternate" {
							return nil, independent
						}
						if kind == "disabled alternate" {
							return muxsession.DisabledConnector{}.Connect(ctx, muxsession.Endpoint{})
						}
						if kind == "disabled with independent failure" {
							return nil, errors.Join(muxsession.ErrConnectorDisabled, independent)
						}
						<-ctx.Done()
						return nil, context.Cause(ctx)
					}),
					RelayWebSocket: muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
						calls[1].Add(1)
						return session, nil
					}),
				}
				result := make(chan error, 1)
				go func() {
					leg, err := prepareConnectorLeg(call, budget, config, p.signer, op.pair, [32]byte{1}, 0, nil, op.initial[0])
					if leg != nil {
						err = errors.Join(err, errors.New("canceled hello exposed a leg"), leg.Close())
					}
					result <- err
				}()
				<-gate.entered
				synctest.Wait()
				if context.Cause(call) != nil {
					t.Fatal("hello did not enter with its original call budget")
				}
				p.cancel(context.Canceled)
				<-closeEntered
				synctest.Wait()
				select {
				case <-result:
					t.Fatal("hello returned before joining its physical close")
				default:
				}
				releaseClose()
				err := <-result
				if !errors.Is(err, context.Canceled) || !errors.Is(err, os.ErrDeadlineExceeded) ||
					session.closes.Load() != 1 || calls[0].Load() != 1 || calls[1].Load() != 1 || len(session.activation) != 0 {
					t.Fatal("hello stop lost its raw result or changed the candidate budget", err)
				}
				p.recordLegRecoveryFailure(err, context.Cause(p.ctx))
				p.mu.Lock()
				retained := p.useErr
				p.mu.Unlock()
				switch kind {
				case "owned hello stop", "disabled alternate":
					if retained != nil {
						t.Error("owned hello interruption became an independent cleanup failure", retained)
					}
				case "typed canceled close":
					if !errors.Is(retained, script.closeErr) {
						t.Error("hello stop hid typed physical cleanup", retained)
					}
				default:
					if !errors.Is(retained, independent) {
						t.Error("hello stop hid an independent candidate, read, or cleanup failure", retained)
					}
				}
			})
		})
	}
}

func TestConnectorStopBeforeFallbackAfterDisabledPrimary(t *testing.T) {
	for _, kind := range []string{"binding stop", "owner stop", "independent failure", "call deadline"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, op := pendingRetryOwner(t, t.Context())
				binding, stop := context.WithCancel(p.ctx)
				defer stop()
				call, finish := context.WithTimeout(binding, 100*time.Millisecond)
				defer finish()
				independent := errors.New("primary failed before cancellation")
				entered, release := make(chan struct{}), make(chan struct{})
				config := Config{
					RelayQUIC: muxsession.ConnectorFunc(func(ctx context.Context, endpoint muxsession.Endpoint) (muxsession.Session, error) {
						_, err := muxsession.DisabledConnector{}.Connect(ctx, endpoint)
						close(entered)
						<-release
						if kind == "independent failure" {
							err = errors.Join(err, independent)
						}
						return nil, err
					}),
					RelayWebSocket: muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
						t.Error("fallback started after stop")
						return nil, independent
					}),
				}
				result := make(chan error, 1)
				go func() {
					_, err := dialConnectorLeg(call, p.packetCtx, config, p.signer, op.pair, [32]byte{1}, 0, nil, op.initial[0])
					result <- err
				}()
				<-entered
				// the disabled primary has its result, but the race has not
				// received it yet. the fallback delay is 250 ms.
				switch kind {
				case "call deadline":
					<-call.Done()
				case "owner stop":
					p.cancel(context.Canceled)
				default:
					stop()
				}
				synctest.Wait()
				close(release)
				err := <-result
				if !errors.Is(err, muxsession.ErrConnectorDisabled) || !errors.Is(err, context.Cause(call)) {
					t.Fatal("lost primary result or race stop", err)
				}
				stop()
				p.recordLegRecoveryFailure(err, context.Cause(binding))
				switch kind {
				case "independent failure":
					if !errors.Is(p.useErr, independent) {
						t.Error("lost independent primary failure", p.useErr)
					}
				case "call deadline":
					if !errors.Is(p.useErr, context.DeadlineExceeded) {
						t.Error("later stop hid the dial deadline", p.useErr)
					}
				default:
					if p.useErr != nil {
						t.Error("unstarted fallback became failed cleanup", p.useErr)
					}
				}
			})
		})
	}
}

func TestConnectorDisabledCandidatesCannotBorrowALaterOwnerStop(t *testing.T) {
	p, _ := pendingRetryOwner(t, t.Context())
	err := &connectorLegAttemptError{context: context.Canceled, count: 2,
		candidates: [2]connectorCandidateFailure{
			{stage: connectorAttemptConnect, cause: muxsession.ErrConnectorDisabled},
			{stage: connectorAttemptConnect, cause: muxsession.ErrConnectorDisabled},
		}}
	p.cancel(context.Canceled)
	p.recordLegRecoveryFailure(err, context.Cause(p.ctx))
	if p.useErr == nil {
		t.Fatal("an all-disabled configuration borrowed a later owner's stop as operation provenance")
	}
}

func TestConnectorOwnerStopAfterHelloWhileJoiningAlternate(t *testing.T) {
	for _, kind := range []string{"clean stop", "independent alternate", "independent close"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, op := pendingRetryOwner(t, t.Context())
				independent := errors.New("independent connector failure")
				script := legRetryScript{response: tunnelv1.HelloAccepted}
				if kind == "independent close" {
					script.closeErr = independent
				}
				session := newLegRetrySession(t, t.Context(), op.pair, 0, script)
				accepted, release := make(chan struct{}), make(chan struct{})
				config := Config{
					RelayQUIC: muxsession.ConnectorFunc(func(race context.Context, _ muxsession.Endpoint) (muxsession.Session, error) {
						<-race.Done()
						close(accepted)
						<-release
						if kind == "independent alternate" {
							return nil, independent
						}
						return nil, muxsession.ErrConnectorDisabled
					}),
					RelayWebSocket: muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) {
						return session, nil
					}),
				}
				result := make(chan error, 1)
				go func() {
					leg, err := dialConnectorLeg(p.ctx, t.Context(), config, p.signer, op.pair, [32]byte{1}, 0, nil, op.initial[0])
					if leg != nil {
						err = errors.Join(err, errors.New("stopped owner received a leg"), leg.Close())
					}
					result <- err
				}()
				// the hello already won the race; stop the owner before the
				// disabled alternate has joined.
				<-accepted
				p.cancel(context.Canceled)
				close(release)
				err := <-result
				if !errors.Is(err, context.Canceled) || session.closes.Load() != 1 {
					t.Fatal("owner stop did not close the authenticated session", err)
				}
				p.recordLegRecoveryFailure(err, context.Cause(p.ctx))
				if kind == "clean stop" && p.useErr != nil {
					t.Fatal("disabled alternate turned a clean owner stop into a cleanup error", p.useErr)
				}
				if kind != "clean stop" && !errors.Is(p.useErr, independent) {
					t.Fatal("owner stop hid an independent failure", p.useErr)
				}
			})
		})
	}
}
