package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// ConnectorAcceptor attests the directly accepted socket source and owns
// bounded native relay candidates. no opening supplies source
// authority. activation alone selects a candidate for packet delivery.
type ConnectorAcceptor struct {
	CurrentLease func() *LeaseSnapshot
	SigningKey   ed25519.PrivateKey
	Claim        ConnectorPeerLegClaimClient
	Publishers   *ServiceRegistry
	Observer     ConnectorDeliveryObserver
	mu           sync.Mutex
	sessions     int
	runs         map[string]int
	legs         map[connectorLegID]int
}

type connectorLegID struct {
	pair       string
	generation int64
	slot       int
}

const ConnectorSessionCapacity = 64
const ConnectorRunSessionCapacity = 8
const ConnectorLegSessionCapacity = 2
const maxConnectorSessions = ConnectorSessionCapacity
const maxConnectorSessionsPerRun = ConnectorRunSessionCapacity

func (a *ConnectorAcceptor) reserve(proof tunnelv1.ConnectorPairLegProof) (func(), error) {
	if a == nil || a.CurrentLease == nil || a.Claim == nil || a.Publishers == nil || len(a.SigningKey) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(a.SigningKey.Seed()), a.SigningKey) {
		return nil, &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}
	}
	id := connectorLegID{proof.PairID, proof.DeliveryGeneration, proof.ConnectionSlot}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessions >= maxConnectorSessions || a.runs[proof.ServiceRunID] >= maxConnectorSessionsPerRun || a.legs[id] >= ConnectorLegSessionCapacity {
		if a.Observer != nil {
			scope := "leg"
			if a.sessions >= maxConnectorSessions {
				scope = "process"
			} else if a.runs[proof.ServiceRunID] >= maxConnectorSessionsPerRun {
				scope = "run"
			}
			a.Observer.ObserveRelayConnectorCapacityRejection(scope)
		}
		return nil, &tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded}
	}
	if a.legs == nil {
		a.legs = make(map[connectorLegID]int)
	}
	if a.runs == nil {
		a.runs = make(map[string]int)
	}
	a.sessions++
	if a.Observer != nil {
		a.Observer.AddRelayConnectorReservations(1)
	}
	a.runs[proof.ServiceRunID]++
	a.legs[id]++
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.sessions--
		if a.Observer != nil {
			a.Observer.AddRelayConnectorReservations(-1)
		}
		a.runs[proof.ServiceRunID]--
		if a.runs[proof.ServiceRunID] == 0 {
			delete(a.runs, proof.ServiceRunID)
		}
		a.legs[id]--
		if a.legs[id] == 0 {
			delete(a.legs, id)
		}
	}), nil
}

type connectorClaim struct {
	receipt tunnelv1.ConnectorPairLegAccepted
	ref     tunnelv1.ServicePublisherConnectionRef
	key     [32]byte
	source  *connectorSocketSource
	signer  *string
}

func (connectorClaim) String() string   { return "connector claim" }
func (connectorClaim) GoString() string { return "connector claim" }

func (a *ConnectorAcceptor) currentLease(proof tunnelv1.ConnectorPairLegProof) (relayv1.RelayLease, bool) {
	return a.validateLease(a.CurrentLease(), proof)
}

func (a *ConnectorAcceptor) validateLease(snapshot *LeaseSnapshot, proof tunnelv1.ConnectorPairLegProof) (relayv1.RelayLease, bool) {
	lease := snapshot.Lease()
	valid := lease.RelayServiceId == proof.RelayServiceID && lease.RelayId == proof.RelayID && lease.RelayRunId == proof.RelayRunID && lease.RelayLeaseRevision > 0 && uint64(lease.RelayLeaseRevision) == proof.RelayLeaseRevision &&
		!lease.Draining && lease.ServingUntil.After(time.Now()) && lease.PeerSigningPublicKey != nil && *lease.PeerSigningPublicKey == base64.RawURLEncoding.EncodeToString(a.SigningKey.Public().(ed25519.PublicKey))
	return lease, valid
}

func (a *ConnectorAcceptor) claim(ctx context.Context, outer muxsession.Session, proof tunnelv1.ConnectorPairLegProof) (_ connectorClaim, retErr error) {
	started := time.Now()
	defer func() {
		if a.Observer != nil {
			a.Observer.ObserveRelayConnectorOperation(observability.ConnectorDeliveryClaim, retErr, time.Since(started))
		}
	}()
	claim, err := a.claimFromControl(ctx, outer, proof)
	if err = errors.Join(err, context.Cause(ctx)); err != nil {
		return connectorClaim{}, connectorClaimError(err)
	}
	return claim, nil
}

// validate the control reply independently of cancellation. claim checks its
// caller before returning authority; renew first checks the retained binding,
// so concurrent cancellation cannot hide a changed key or an expired deadline.
func (a *ConnectorAcceptor) claimFromControl(ctx context.Context, outer muxsession.Session, proof tunnelv1.ConnectorPairLegProof) (connectorClaim, error) {
	denied := &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}
	accepted, ok := outer.(muxsession.AcceptedPeer)
	if !ok || proof.Validate() != nil {
		return connectorClaim{}, denied
	}
	observed, err := newConnectorSocketSource(accepted)
	if err != nil {
		return connectorClaim{}, denied
	}
	source := observed.ip
	opening := a.CurrentLease()
	lease, valid := a.validateLease(opening, proof)
	if !valid {
		// a restarted relay can receive a proof for its predecessor before the
		// connector observes replacement assignments. reject this path without
		// claiming that control revoked the retained subject's authority.
		return connectorClaim{}, &tunnel.ProtocolError{Code: tunnelv1.StaleConnectionAssignment}
	}
	message, err := proof.RelayClaimMessage(source)
	if err != nil {
		return connectorClaim{}, denied
	}
	started := time.Now()
	claim, err := a.Claim.ClaimConnectorPeerPairLegFromAcceptedSocket(ctx, lease, source, proof, ed25519.Sign(a.SigningKey, message))
	if err != nil {
		return connectorClaim{}, err
	}
	key, keyErr := base64.RawURLEncoding.Strict().DecodeString(claim.Key)
	defer clear(key)
	duration := claim.ExpiresAt.Sub(claim.ObservedAt)
	until := started.Add(duration)
	state := tunnelv1.ConnectorPeerLegBindingState(claim.BindingState)
	_, idErr := tunnelv1.ParsePeerDeliveryIdentifier(claim.DeliveryId)
	if claim.PairId != proof.PairID || claim.DeliveryGeneration != proof.DeliveryGeneration || claim.ConnectionSlot != proof.ConnectionSlot || claim.SourceIp != source.String() ||
		(state != tunnelv1.ConnectorPeerLegBindingActive && state != tunnelv1.ConnectorPeerLegBindingPrepared) ||
		state == tunnelv1.ConnectorPeerLegBindingPrepared && duration > 10*time.Second ||
		keyErr != nil || len(key) != 32 || idErr != nil || claim.ObservedAt.IsZero() || duration <= 0 || duration > 5*time.Minute || !until.After(time.Now()) {
		return connectorClaim{}, denied
	}
	current := a.CurrentLease()
	if _, valid := a.validateLease(current, proof); !valid || current.lease.PeerSigningPublicKey != opening.lease.PeerSigningPublicKey {
		return connectorClaim{}, &tunnel.ProtocolError{Code: tunnelv1.StaleConnectionAssignment}
	}
	if err := observed.check(); err != nil {
		return connectorClaim{}, err
	}
	r := connectorClaim{source: observed, signer: opening.lease.PeerSigningPublicKey, receipt: tunnelv1.ConnectorPairLegAccepted{PairID: claim.PairId, DeliveryID: claim.DeliveryId, DeliveryGeneration: claim.DeliveryGeneration, BindingState: state, ConnectionSlot: claim.ConnectionSlot, SourceIP: claim.SourceIp, ObservedAt: time.Now(), ExpiresAt: until},
		ref: tunnelv1.ServicePublisherConnectionRef{ServiceID: proof.ServiceID, ServiceRunID: proof.ServiceRunID, RunNumber: uint64(proof.RunNumber), PublisherConnectionID: proof.PublisherConnectionID, ConnectionSlot: uint8(proof.ConnectionSlot), ConnectionAssignmentRevision: uint64(proof.AssignmentRevision), RelayServiceID: proof.RelayServiceID}}
	copy(r.key[:], key)
	if r.key == [32]byte{} {
		return connectorClaim{}, denied
	}
	return r, nil
}

func (a *ConnectorAcceptor) serve(ctx context.Context, outer muxsession.Session, session *tunnel.Session, proof tunnelv1.ConnectorPairLegProof, claim connectorClaim) (retErr error) {
	started := time.Now()
	defer func() {
		if a.Observer != nil {
			a.Observer.ObserveRelayConnectorOperation(observability.ConnectorDeliverySession, retErr, time.Since(started))
		}
	}()
	opening := a.CurrentLease()
	lease, valid := a.validateLease(opening, proof)
	connection, present := a.Publishers.connectorCandidate(claim.ref, lease)
	if !valid || !present || opening.lease.PeerSigningPublicKey != claim.signer {
		return &tunnel.ProtocolError{Code: tunnelv1.StaleConnectionAssignment}
	}
	grant := connectorPacketGrant{connection.packetAuthority(a.CurrentLease, opening), claim.signer}
	packets, err := newConnectorPacketSession(ctx, outer, packetStreamReader)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, packets.Close()) }()
	if claim.source == nil {
		return &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}
	}
	// before activation there is no forwarding worker to observe that this
	// leg lost its packet reader. interrupt the control read in either phase.
	d := newConnectorDelivery(packets.Context(), connection.packets.Done(), proof, claim, grant)
	defer d.close()
	active := claim.receipt.BindingState == tunnelv1.ConnectorPeerLegBindingActive
	if a.Observer != nil {
		a.Observer.AddRelayConnectorSessions(active, 1)
		defer func() { a.Observer.AddRelayConnectorSessions(active, -1) }()
	}
	id, _ := tunnelv1.ParsePeerDeliveryIdentifier(claim.receipt.DeliveryID)
	binding := peerBinding(claim, id, 1, d.admit)
	if a.Observer != nil {
		binding.ObservePacket = func(event peer.PacketEvent) {
			if event.Stage == peer.Submitted {
				a.Observer.ObserveRelayConnectorPacket(true, event.Bytes+tunnelv1.PeerPacketOverhead, nil)
			}
		}
	}
	carrier, err := packets.Register(binding, false)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, peer.CloseCarrier(carrier)) }()
	d.carrier = newConnectorBindingCarrier(carrier, claim.source, d.admit, d.cancel)
	d.carrier.observer = a.Observer
	err = session.HandleConnectorLegControl(d.ctx, func(ctx context.Context, selection tunnelv1.ConnectorLegBinding) error {
		started := time.Now()
		_, err := connection.packets.selectBridge(ctx, a, d, id, selection)
		if a.Observer != nil {
			a.Observer.ObserveRelayConnectorOperation(observability.ConnectorDeliveryActivate, err, time.Since(started))
		}
		return err
	}, func(ctx context.Context, proof tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
		started := time.Now()
		next, err := d.renew(ctx, a, outer, proof)
		if a.Observer != nil {
			a.Observer.ObserveRelayConnectorOperation(observability.ConnectorDeliveryRenew, err, time.Since(started))
			if nextActive := next.BindingState == tunnelv1.ConnectorPeerLegBindingActive; err == nil && nextActive != active {
				a.Observer.AddRelayConnectorSessions(active, -1)
				active = nextActive
				a.Observer.AddRelayConnectorSessions(active, 1)
			}
		}
		return next, err
	})
	// a connector closes its management connection to retire the leg. only
	// accept a matching normal end of the session and control read. cleanup
	// failures still join the result in the deferred owners above.
	if muxsession.NormalSessionCloseOnly(err) && muxsession.NormalSessionCloseOnly(outer.Err()) {
		return nil
	}
	return err
}
