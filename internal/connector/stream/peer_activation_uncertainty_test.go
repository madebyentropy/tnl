package stream

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type uncertainActivationControl struct {
	Control
	rebind func(context.Context, controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error)
	renew  func() error
}

func (c uncertainActivationControl) RebindConnectorPeerPair(ctx context.Context, _, _ string, request controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error) {
	return c.rebind(ctx, request)
}

func (c uncertainActivationControl) RenewConnectorPeerPair(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
	return controlv1.ConnectorPeerPairRenewal{}, c.renew()
}

func TestConnectorUncertainActivationPinsPhaseAndDefersAuthorityRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
		defer stop()
		p, op := pendingRetryOwner(t, ctx)
		p.run.PairReady = &controlv1.ConnectorPeerPairReady{PublisherIdentityId: p.pair.PublisherIdentityId, Relays: p.pair.Relays}
		pendingRetryEndpoint(t, ctx, p, op)

		// enter after relay activation, before control activation. actual peer
		// endpoints generate both path proofs; the control reply is the fault.
		var remotePaths [2]peer.Carrier
		for slot := range remotePaths {
			op.legs[slot], _ = pendingRetryLeg(t, ctx, p, op, slot, legRetryScript{response: tunnelv1.HelloAccepted})
			left, right := make(chan []byte, 64), make(chan []byte, 64)
			localLife, closeLocal := context.WithCancel(ctx)
			remoteLife, closeRemote := context.WithCancel(ctx)
			local := &ownerTeardownCarrier{ctx: localLife, cancel: closeLocal, input: left, output: right}
			remotePaths[slot] = &ownerTeardownCarrier{ctx: remoteLife, cancel: closeRemote, input: right, output: left}
			if err := p.endpoint.InstallBindingCarrier(connectorBindingRevision(op.pair), slot, local); err != nil {
				t.Fatal(err)
			}
			op.installed[slot], op.activated[slot] = true, true
		}
		remote, err := peer.New(ctx, peer.Config{Key: [32]byte{1}, Role: 1, Binding: connectorBindingRevision(op.pair), Paths: remotePaths})
		if err != nil {
			t.Fatal(err)
		}
		defer remote.Close()

		ownerUntil, runUntil, permissionUntil := p.until, p.run.ValidUntil, p.permission.ExpiresAt
		pendingUntil, preparedUntil, original := op.until, p.preparedUntil, p.pair
		denied := &clientcontrol.ProblemError{Status: http.StatusForbidden, Problem: controlv1.Problem{Code: controlv1.Forbidden}}
		var first []byte
		var firstAt, phaseStarted time.Time
		var phase *connectorRebindPhase
		activations, renewals, inspections := 0, 0, 0
		p.config.Control = uncertainActivationControl{
			renew: func() error {
				renewals++
				return errors.New("old generation renewed during uncertain activation")
			},
			rebind: func(call context.Context, request controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error) {
				if call.Err() != nil {
					t.Error("control phase entered after its call stopped")
				}
				if until, ok := call.Deadline(); !ok || until.After(ownerUntil) {
					t.Error("control phase escaped the original owner deadline")
				}
				if request.Phase == controlv1.ConnectorPeerPairInspect {
					inspections++
					active, pending := original, op.pair
					pending.PublisherPreparedUntil, pending.PublisherProvedUntil = new(pendingUntil), new(pendingUntil)
					return controlv1.ConnectorPeerPairRebindState{Active: &active, Pending: &pending,
						HighWaterGeneration: pending.DeliveryGeneration, ReadyRelays: pending.Relays, PendingUntil: new(pendingUntil),
						Operation: &controlv1.ConnectorPeerPairRebindOperation{OperationId: pending.OperationId,
							DeliveryGeneration: pending.DeliveryGeneration, Status: controlv1.ConnectorPeerPairOperationPending}}, nil
				}
				activations++
				message, proofErr := controlv1.ConnectorPeerPairRebindProofMessage(p.run.ServiceID, original.PairId, request)
				signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(request.Signature)
				if request.Phase != controlv1.ConnectorPeerPairActivate || len(request.PathProofs) != 2 ||
					proofErr != nil || signatureErr != nil || !ed25519.Verify(p.signer.PublicKey, message, signature) {
					t.Error("coordinator did not send a signed activation with both path proofs")
				}
				wire, marshalErr := json.Marshal(request)
				if marshalErr != nil {
					t.Error(marshalErr)
				}
				if first == nil {
					first, firstAt, phase = wire, time.Now(), op.activate
					phaseStarted = phase.started
				} else if !bytes.Equal(first, wire) || op.activate != phase || !phase.started.Equal(phaseStarted) {
					t.Error("lost activation reply changed its signed phase, proof, or request-start fence")
				}
				if !p.until.Equal(ownerUntil) || !p.run.ValidUntil.Equal(runUntil) ||
					!p.permission.ExpiresAt.Equal(permissionUntil) || !op.until.Equal(pendingUntil) ||
					!p.preparedUntil.Equal(preparedUntil) || p.pair.DeliveryGeneration != original.DeliveryGeneration {
					t.Error("uncertain activation extended authority or published an unconfirmed generation")
				}
				// keep uncertainty across the ordinary two-second authority tick.
				// a later received denial must remain the exact terminal cause.
				if time.Since(firstAt) < 3*time.Second {
					return controlv1.ConnectorPeerPairRebindState{}, io.ErrUnexpectedEOF
				}
				return controlv1.ConnectorPeerPairRebindState{}, denied
			},
		}
		done := startPendingRetryRefresh(t, p)
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("uncertain activation did not reach its terminal reply")
		}
		if activations < 2 || inspections != 1 || renewals != 0 || p.rebind != op || op.activate != phase ||
			!errors.Is(context.Cause(p.ctx), denied) || !errors.Is(p.servingErr, denied) {
			t.Fatal("activation uncertainty lost its phase, stale-renewal fence, or received denial",
				activations, inspections, renewals, context.Cause(p.ctx))
		}
	})
}
