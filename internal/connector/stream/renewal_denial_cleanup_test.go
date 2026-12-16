package stream

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type renewalDenialTransport struct {
	*legRetrySession
	acknowledge func() error
}

func (s renewalDenialTransport) OpenStream(ctx context.Context) (muxsession.Stream, error) {
	stream, err := s.legRetrySession.OpenStream(ctx)
	return renewalDenialAcknowledgment{Stream: stream, acknowledge: s.acknowledge}, err
}

type renewalDenialAcknowledgment struct {
	muxsession.Stream
	acknowledge func() error
}

func (s renewalDenialAcknowledgment) CloseWrite() error { return s.acknowledge() }

func TestConnectorLegDenialWhileSiblingRenewalIsUnavailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget, finish := context.WithTimeout(t.Context(), 5*time.Second)
		defer finish()
		p, _ := pendingRetryOwner(t, budget)
		p.rebind, p.recoveryState, p.bindingCtx = nil, connectorBindingReady, budget
		p.endpoint = &peer.Endpoint{}
		var gates [2]*fixtureTLSGate
		for slot, code := range []tunnelv1.ErrorCode{tunnelv1.Unavailable, tunnelv1.Unauthenticated} {
			gates[slot] = &fixtureTLSGate{entered: make(chan struct{}), release: make(chan struct{})}
			raw := newLegRetrySession(t, budget, p.pair, slot, legRetryScript{
				response: tunnelv1.HelloAccepted, renewalGate: gates[slot], renewalCode: code,
			})
			leg, err := dialConnectorLeg(budget, budget, Config{
				RelayQUIC:      muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) { return raw, nil }),
				RelayWebSocket: muxsession.DisabledConnector{},
			}, p.signer, p.pair, [32]byte{1}, slot, nil, tunnelv1.ConnectorHandoffID{byte(slot + 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer leg.Close()
			p.paths[slot].leg = leg
			p.paths[slot].probeAfter = time.Now().Add(time.Minute)
		}
		for slot := range gates {
			p.servingWorkers.Go(func() { p.maintainLeg(slot) })
		}
		for _, gate := range gates {
			select {
			case <-gate.entered:
			case <-budget.Done():
				t.Fatal("both renewals must enter before revocation")
			}
		}
		close(gates[1].release)
		<-p.ctx.Done()
		var denial *tunnel.ProtocolError
		if !errors.As(context.Cause(p.ctx), &denial) || denial.Code != tunnelv1.Unauthenticated {
			t.Fatal("denial did not immediately stop serving", context.Cause(p.ctx))
		}
		close(gates[0].release)
		p.servingWorkers.Wait()
		if p.useErr != nil || !errors.Is(p.servingErr, denial) {
			t.Fatal("relay replies became failed cleanup or lost the denial", p.servingErr, p.useErr)
		}
		session := p.paths[0].leg.session
		var retry error
		var visit func(error)
		visit = func(err error) {
			if session.ConnectorLegRenewalRetryOnly(err) {
				retry = err
				return
			}
			switch wrapped := err.(type) {
			case interface{ Unwrap() []error }:
				for _, child := range wrapped.Unwrap() {
					visit(child)
				}
			case interface{ Unwrap() error }:
				visit(wrapped.Unwrap())
			}
		}
		visit(p.servingErr)
		if retry == nil || !IsRelayRenewalDenial(p.legResultAfterStop(0, session, retry)) {
			t.Fatal("lost the sibling's synchronized retry reply", p.servingErr)
		}
		physical := errors.Join(retry, &tunnel.SessionCleanupError{Err: context.Canceled})
		if p.legResultAfterStop(1, session, retry) != retry || p.legResultAfterStop(0, p.paths[1].leg.session, retry) != retry ||
			p.legResultAfterStop(0, session, physical) != physical || IsRelayRenewalDenial(errors.Join(p.servingErr, physical)) {
			t.Fatal("same-slot, foreign or mixed result acquired clean denial provenance")
		}
	})
}

func TestConnectorRenewalDenialKeepsAcknowledgmentFailureAfterCarrierClosure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget, finish := context.WithTimeout(t.Context(), 5*time.Second)
		defer finish()
		p, _ := pendingRetryOwner(t, budget)
		p.rebind, p.recoveryState = nil, connectorBindingReady
		p.endpoint = &peer.Endpoint{}
		p.paths[0].probeAfter = time.Now().Add(time.Minute)
		p.paths[0].carrier = peer.NewCarrierSlot()
		defer p.paths[0].carrier.Close()
		raw := newLegRetrySession(t, budget, p.pair, 0, legRetryScript{
			response: tunnelv1.HelloAccepted, renewalCode: tunnelv1.Unauthenticated,
		})
		physical := errors.New("independent acknowledgment close failure")
		transport := renewalDenialTransport{legRetrySession: raw, acknowledge: func() error {
			// the received denial and physical failure precede the next guard.
			// carrier loss and expiry cannot replace that entered result.
			p.run.ValidUntil = time.Now()
			return errors.Join(raw.Close(), physical)
		}}
		leg, err := dialConnectorLeg(budget, budget, Config{
			RelayQUIC:      muxsession.ConnectorFunc(func(context.Context, muxsession.Endpoint) (muxsession.Session, error) { return transport, nil }),
			RelayWebSocket: muxsession.DisabledConnector{},
		}, p.signer, p.pair, [32]byte{1}, 0, nil, tunnelv1.ConnectorHandoffID{1})
		if err != nil {
			t.Fatal(err)
		}
		defer leg.Close()
		changed := make(chan struct{})
		close(changed)
		// an authority notification in the final interval cannot extend this
		// leg. only a later pair horizon should send the scripted renewal.
		original := p.until
		p.until = time.Now().Add(time.Millisecond)
		if disposition, err := p.maintainConnectorLeg(budget, 0, leg, changed); disposition != retryAttempt || err != nil || p.terminalDenied != nil {
			t.Fatal("redundant renewal entered the relay exchange before pair expiry", disposition, err)
		}
		p.until = original
		disposition, err := p.maintainConnectorLeg(budget, 0, leg, changed)
		var cleanup *tunnel.SessionCleanupError
		if disposition != terminateConnection || !errors.Is(err, physical) || !errors.As(err, &cleanup) ||
			!leg.session.ConnectorLegRenewalDenied(err) || p.terminalDenied == nil {
			t.Fatal("carrier loss replaced the entered denial or physical acknowledgment failure", disposition, err)
		}
		p.cancel(context.Canceled)
		p.recordLegRecoveryFailure(err, context.Cause(p.ctx))
		if !errors.Is(p.useErr, physical) || !errors.As(p.useErr, &cleanup) || p.servingErr != nil {
			t.Fatal("mixed denial acquired serving-only provenance after join", p.servingErr, p.useErr)
		}
	})
}
