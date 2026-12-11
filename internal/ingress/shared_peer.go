package ingress

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

type servicePeerKey struct{ ingressRun, run string }

var errSharedPeerUnsupported = errors.New("ingress: shared peer unavailable before visitor bytes")

const (
	servicePeerProbeInterval = time.Second
	servicePeerPathTimeout   = 3 * time.Second
)

type ingressPeerCarrier struct {
	relay      ingressv1.ServiceRelay
	header     tunnelv1.ServiceForwardingHeader
	probeUntil time.Time
}
type ingressPeerVisitor struct {
	ctx     context.Context
	cancel  context.CancelFunc
	reserve func(context.Context) error
	once    sync.Once
	result  error
	closing bool
	work    sync.WaitGroup
}
type ingressPeer struct {
	owner            *Forwarder
	key              servicePeerKey
	id               string
	secret           [32]byte
	ctx              context.Context
	cancel           context.CancelFunc
	ready, done      chan struct{}
	setupErr         error
	setupUnsupported bool
	cleanupErr       error
	cleanupMu        sync.Mutex
	paths            [2]*peer.CarrierSlot
	packets          *peer.Endpoint
	transport        *peer.SessionTransport
	session          muxsession.MeasuredSession
	observations     ingressPeerObservations
	connection       *quic.Conn
	streams          int
	direct           bool
	control          *tunnel.PeerControl
	authority        tunnelv1.ServiceForwardingHeader
	workers          sync.WaitGroup
	visitorWork      sync.WaitGroup
	gate             chan struct{}
	mu               sync.Mutex
	visitors         map[string]*ingressPeerVisitor
	carriers         [2]*ingressPeerCarrier
	repairs          [2]*ingressPeerRepair
	revisions        [2]uint64
	lastUsed         time.Time
	closed           bool
}

func (f *Forwarder) PeerSnapshot() observability.PeerSnapshot {
	return f.peerSnapshot("")
}

// ServiceRunPeerSnapshot retains setup and retiring peers for one run, without
// mixing its delivery health with other publications sharing this forwarder.
func (f *Forwarder) ServiceRunPeerSnapshot(runID string) observability.PeerSnapshot {
	if runID == "" {
		return observability.PeerSnapshot{}
	}
	return f.peerSnapshot(runID)
}

func (f *Forwarder) peerSnapshot(runID string) observability.PeerSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	var snapshot observability.PeerSnapshot
	for key, p := range f.sharedPeers {
		if runID != "" && key.run != runID {
			continue
		}
		snapshot.Peers++
		p.mu.Lock()
		snapshot.Visitors += int64(len(p.visitors))
		p.mu.Unlock()
		select {
		case <-p.ready:
			if p.setupErr == nil && p.packets != nil {
				for slot := range 2 {
					if p.packets.PathHealthy(slot) {
						snapshot.HealthyCarriers++
					}
				}
			}
		default:
		}
	}
	return snapshot
}

func (f *Forwarder) openSharedServicePeer(ctx context.Context, relay ingressv1.ServiceRelay, h tunnelv1.ServiceForwardingHeader, reserve func(context.Context) error) (net.Conn, error) {
	key := servicePeerKey{h.PublicService.IngressRunID, h.ServiceRunID}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil, net.ErrClosed
	}
	p := f.sharedPeers[key]
	if p == nil {
		if len(f.sharedPeers) >= f.peerLimit {
			f.mu.Unlock()
			return nil, f.rejectPeerCapacity("ingress_shared_peers")
		}
		life, cancel := context.WithCancel(f.context)
		p = &ingressPeer{owner: f, key: key, ctx: life, cancel: cancel, ready: make(chan struct{}), done: make(chan struct{}), gate: make(chan struct{}, 1), visitors: make(map[string]*ingressPeerVisitor), lastUsed: time.Now()}
		if f.sharedPeers == nil {
			f.sharedPeers = make(map[servicePeerKey]*ingressPeer)
		}
		f.sharedPeers[key] = p
		f.workers.Add(1)
		go p.serve()
	}
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-p.ready:
	}
	if p.setupErr != nil {
		if p.setupUnsupported && ctx.Err() == nil {
			return nil, errors.Join(errSharedPeerUnsupported, p.setupErr)
		}
		return nil, &tunnel.OpeningError{Step: "open_publisher_peer", Err: p.setupErr}
	}
	return p.openVisitor(ctx, h, reserve)
}

func (p *ingressPeer) header(state ServicePeerState, relay ingressv1.ServiceRelay, mode tunnelv1.ServicePeerMode, revision uint64, visitor string) tunnelv1.ServiceForwardingHeader {
	ingress := state.Ingress
	authority := state.Authority
	return tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerCarrierStream, ServiceID: state.ServiceID, ServiceRunID: state.RunID, RunNumber: state.RunNumber, PublicService: &ingress, VisitorConnectionID: visitor,
		PublisherConnectionID: relay.PublisherConnectionId, ConnectionAssignmentRevision: uint64(relay.ConnectionAssignmentRevision), ExpiresAt: state.Until},
		ConnectionSlot: uint8(relay.ConnectionSlot), RelayServiceID: relay.RelayServiceId, RelayID: relay.RelayId, RelayRunID: relay.RelayRunId, RelayLeaseRevision: uint64(relay.RelayLeaseRevision), ServingUntil: relay.ServingUntil,
		Peer: &tunnelv1.ServicePeerOffer{Mode: mode, PeerID: p.id, Revision: revision, Authority: &authority, ServerName: state.Hostname, Direct: p.owner.peerSocket != nil && !p.owner.peerConnectivity.DisableDirect}}
}

func (p *ingressPeer) command(ctx context.Context, h tunnelv1.ServiceForwardingHeader, relay ingressv1.ServiceRelay) error {
	target := relayTarget{address: relay.InternalRelayAddress, serverName: relay.TlsServerName, relayServiceID: relay.RelayServiceId, relayID: relay.RelayId, relayRunID: relay.RelayRunId, relayLeaseRevision: uint64(relay.RelayLeaseRevision)}
	session, _, _, err := p.owner.session(ctx, target)
	if err != nil {
		return err
	}
	stream, _, err := session.OpenServiceForwardingDelivery(ctx, h)
	if err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return &tunnel.SessionCleanupError{Err: err}
	}
	return nil
}

func (p *ingressPeer) serve() {
	defer p.owner.workers.Done()
	defer close(p.done)
	ready := false
	defer func() {
		p.cancel()
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		if p.session != nil {
			p.recordCleanup(p.session.Close())
		}
		if p.control != nil {
			p.recordCleanup(p.control.CloseCleanup())
		}
		if p.transport != nil {
			p.recordCleanup(p.transport.Close())
		}
		if p.packets != nil {
			p.recordCleanup(p.packets.Close())
		}
		p.workers.Wait()
		p.visitorWork.Wait()
		if !ready {
			if p.cleanupErr != nil {
				p.setupUnsupported = false
				p.setupErr = errors.Join(p.setupErr, p.cleanupErr)
			}
			close(p.ready)
		}
		p.owner.mu.Lock()
		p.owner.closeErr = errors.Join(p.owner.closeErr, p.cleanupErr)
		if p.owner.sharedPeers[p.key] == p {
			delete(p.owner.sharedPeers, p.key)
		}
		p.owner.mu.Unlock()
	}()
	setup, finish := context.WithTimeout(p.ctx, 10*time.Second)
	defer finish()
	state, err := p.owner.peerState(setup, p.key.run, p.key.ingressRun)
	if err == nil {
		p.id, err = opaqueid.New(tunnelv1.IngressPeerPrefix)
	}
	if err == nil {
		_, err = rand.Read(p.secret[:])
	}
	if err != nil {
		p.setupErr = err
		return
	}
	p.paths = [2]*peer.CarrierSlot{peer.NewCarrierSlot(), peer.NewCarrierSlot()}
	var direct *peer.CarrierSlot
	if p.owner.peerSocket != nil && !p.owner.peerConnectivity.DisableDirect {
		direct = peer.NewCarrierSlot()
	}
	p.packets, err = peer.New(p.ctx, peer.Config{Key: p.secret, Role: 0, Binding: peer.BindingRevision{PairID: p.id, Generation: 1}, Paths: [2]peer.Carrier{p.paths[0], p.paths[1]}, Direct: direct, PathSelection: p.owner.peerMode,
		ProbeInterval: servicePeerProbeInterval, PathTimeout: servicePeerPathTimeout})
	if err != nil {
		p.setupErr = err
		return
	}
	// the first carrier establishes QUIC; its setup owns no visitor identity.
	var failures error
	allUnsupported := len(state.Relays) != 0
	for _, relay := range state.Relays {
		if err = p.openCarrier(setup, state, relay, nil); err != nil {
			failures = errors.Join(failures, err)
			_, unsupported := err.(*unsupportedPeerCarrierError)
			allUnsupported = allUnsupported && unsupported
			if p.transport != nil {
				break
			}
		}
		if p.session != nil {
			break
		}
	}
	if p.session == nil {
		p.setupErr = errors.Join(ErrServiceAdmission, failures)
		p.setupUnsupported = allUnsupported && setup.Err() == nil
		return
	}
	stream, err := p.session.OpenStream(setup)
	if err == nil {
		until, _ := setup.Deadline()
		err = stream.SetDeadline(until)
	}
	if err == nil {
		err = tunnelv1.WriteServicePeerReady(stream)
	}
	if err == nil {
		var frame tunnelv1.ReturnFrame
		frame, err = tunnelv1.ReadReturnFrame(stream)
		if err == nil && frame.Kind != tunnelv1.ReturnAccepted {
			err = ErrServiceAdmission
		}
	}
	if err == nil {
		err = stream.SetDeadline(time.Time{})
	}
	if err == nil {
		p.control, err = tunnel.NewPeerControl(p.ctx, stream, p.streams+3, p.controlRequest)
	}
	if err != nil {
		p.setupErr = err
		return
	}
	// connectivity uses the same stable endpoint and QUIC connection as every
	// visitor. it is never restarted by stream admission or carrier repair.
	if p.direct {
		connectivity := peer.NewConnectivity(p.owner.peerSocket, p.connection, p.packets, true, p.owner.peerConnectivity, nil)
		var addresses [2]string
		for _, relay := range state.Relays {
			addresses[relay.ConnectionSlot] = relay.RelayAddress
		}
		connectivity.SetBinding(peer.ConnectivityBinding{Revision: peer.BindingRevision{PairID: p.id, Generation: 1}, DeliveryID: base64.RawURLEncoding.EncodeToString(p.secret[:16]), RelayAddresses: addresses})
		p.workers.Go(func() {
			if err := connectivity.Serve(p.ctx); err != nil && p.ctx.Err() == nil {
				p.cancel()
			}
		})
	}
	finish()
	ready = true
	close(p.ready)
	if err := p.refreshCarriers(state); err != nil {
		return
	}
	ticker := time.NewTicker(servicePeerProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.session.Done():
			return
		case <-p.control.Done():
			return
		case <-ticker.C:
		}
		p.mu.Lock()
		idle := len(p.visitors) == 0 && time.Since(p.lastUsed) >= 10*time.Second
		p.mu.Unlock()
		if idle {
			return
		}
		refresh, stopRefresh := context.WithDeadline(p.ctx, state.Until)
		next, readErr := p.owner.peerState(refresh, p.key.run, p.key.ingressRun)
		stopRefresh()
		if readErr != nil {
			if !state.Until.After(time.Now()) {
				return
			}
			continue
		}
		if next.Ingress != state.Ingress || next.ServiceID != state.ServiceID || next.RunNumber != state.RunNumber {
			return
		}
		state = next
		if err := p.refreshCarriers(state); err != nil {
			return
		}
		// run authority can renew over direct delivery while both relays are
		// absent. the old relay reference identifies bootstrap provenance only;
		// it does not authorize a new relay connection or visitor.
		if selected, available := p.packets.ObserveDelivery(); available {
			call, cancel := context.WithTimeout(p.ctx, 2*time.Second)
			p.mu.Lock()
			h := p.authority
			p.mu.Unlock()
			offer := *h.Peer
			offer.Mode, offer.Authority = tunnelv1.ServicePeerRenew, &state.Authority
			h.Peer, h.ExpiresAt = &offer, state.Until
			h = p.observations.header(h, state, selected, available)
			proof, err := visitortoken.SignServicePeer(state.Key, h, p.secret)
			if err == nil {
				_ = p.control.Request(call, tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlRenew, Header: &h, Proof: proof.Proof})
			}
			cancel()
		}
	}
}

func (p *ingressPeer) recordCleanup(err error) {
	if err != nil && !muxsession.NormalSessionCloseOnly(err) && !failure.Only(err, context.Cause(p.ctx)) {
		p.cleanupMu.Lock()
		p.cleanupErr = errors.Join(p.cleanupErr, &tunnel.SessionCleanupError{Err: err})
		p.cleanupMu.Unlock()
	}
}

func (p *ingressPeer) controlRequest(ctx context.Context, m tunnelv1.PeerControlMessage) error {
	if m.Kind != tunnelv1.PeerControlCapacity {
		return ErrServiceAdmission
	}
	p.mu.Lock()
	v := p.visitors[m.VisitorConnectionID]
	if v == nil || v.reserve == nil || v.closing {
		p.mu.Unlock()
		return ErrServiceAdmission
	}
	v.work.Add(1)
	p.mu.Unlock()
	defer v.work.Done()
	call, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	stop := context.AfterFunc(v.ctx, func() { defer close(stopped); cancel() })
	defer func() {
		cancel()
		if !stop() {
			<-stopped
		}
	}()
	v.once.Do(func() { v.result = v.reserve(call) })
	return errors.Join(v.result, context.Cause(call), context.Cause(v.ctx))
}

func (p *ingressPeer) openVisitor(ctx context.Context, h tunnelv1.ServiceForwardingHeader, reserve func(context.Context) error) (net.Conn, error) {
	select {
	case p.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-p.ctx.Done():
		return nil, ErrServiceAdmission
	}
	if ctx.Err() != nil || p.ctx.Err() != nil {
		<-p.gate
		return nil, errors.Join(ErrServiceAdmission, context.Cause(ctx), context.Cause(p.ctx))
	}
	selected := p.carriers[h.ConnectionSlot]
	if selected == nil || tunnel.ServiceForwardingRef(selected.header) != tunnel.ServiceForwardingRef(h) {
		<-p.gate
		return nil, ErrServiceAdmission
	}
	life, cancel := context.WithCancel(p.ctx)
	v := &ingressPeerVisitor{ctx: life, cancel: cancel, reserve: reserve}
	p.mu.Lock()
	if p.closed || p.ctx.Err() != nil || p.visitors[h.VisitorConnectionID] != nil {
		p.mu.Unlock()
		<-p.gate
		cancel()
		return nil, ErrServiceAdmission
	}
	if len(p.visitors) >= p.streams {
		p.mu.Unlock()
		<-p.gate
		cancel()
		return nil, &tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded}
	}
	p.visitors[h.VisitorConnectionID] = v
	p.visitorWork.Add(1)
	p.lastUsed = time.Now()
	p.mu.Unlock()
	reserved := 0
	var err error
	for _, slot := range []int{int(h.ConnectionSlot), 1 - int(h.ConnectionSlot)} {
		carrier := p.carriers[slot]
		if carrier == nil {
			continue
		}
		command := carrier.header
		offer := *command.Peer
		offer.Mode = tunnelv1.ServicePeerReserve
		command.Peer = &offer
		command.VisitorConnectionID = h.VisitorConnectionID
		call, finish := ctx, func() {}
		if carrier != selected {
			// the selected carrier has already reserved this visitor. a silent
			// sibling gets the ordinary relay-attempt budget, not the remainder
			// of the visitor's whole admission deadline.
			call, finish = backendAttemptContext(ctx, 2)
		}
		err = p.command(call, command, carrier.relay)
		finish()
		if err != nil {
			// an absent carrier cannot admit this visitor or remain eligible
			// for its packets. keep the surviving carrier; repair reserves all
			// visitors before this slot becomes eligible again.
			var rejected *tunnel.ProtocolError
			capacity := errors.As(err, &rejected) && rejected.Code == tunnelv1.CapacityExceeded
			var cleanup *tunnel.SessionCleanupError
			physicalFailure := errors.As(err, &cleanup)
			if !capacity {
				// a lost response can leave a late reservation at the relay.
				// fence the entire connection before forgetting this attempt.
				closeErr := p.paths[slot].Install(nil)
				p.recordCleanup(closeErr)
				p.carriers[slot] = nil
				err = errors.Join(err, closeErr)
				if carrier != selected && ctx.Err() == nil && !physicalFailure && closeErr == nil {
					err = nil
					continue
				}
			}
			break
		}
		reserved++
	}
	<-p.gate
	if err != nil || reserved == 0 {
		p.releaseVisitor(h.VisitorConnectionID, v)
		return nil, errors.Join(ErrServiceAdmission, err)
	}
	h.Peer = &tunnelv1.ServicePeerOffer{Mode: tunnelv1.ServicePeerVisitor, PeerID: p.id, ServerName: h.Peer.ServerName}
	connection, err := openPeerVisitorDelivery(ctx, life, p.session, h)
	if err != nil {
		p.releaseVisitor(h.VisitorConnectionID, v)
		return nil, err
	}
	return &sharedServiceVisitor{DeliveryConn: connection, release: func() { p.releaseVisitor(h.VisitorConnectionID, v) }}, nil
}

func (p *ingressPeer) releaseVisitor(id string, v *ingressPeerVisitor) {
	defer p.visitorWork.Done()
	p.mu.Lock()
	v.closing = true
	v.cancel()
	p.mu.Unlock()
	v.work.Wait()
	select {
	case p.gate <- struct{}{}:
	case <-p.ctx.Done():
		p.mu.Lock()
		delete(p.visitors, id)
		p.mu.Unlock()
		return
	}
	defer func() { <-p.gate }()
	for slot, carrier := range p.carriers {
		if carrier == nil {
			continue
		}
		h := carrier.header
		offer := *h.Peer
		offer.Mode = tunnelv1.ServicePeerRelease
		h.Peer = &offer
		h.VisitorConnectionID = id
		call, finish := context.WithTimeout(p.ctx, time.Second)
		err := p.command(call, h, carrier.relay)
		finish()
		if err != nil {
			// losing a release must not leave an indefinitely charged visitor
			// on an otherwise live connection. repair restores only live IDs.
			p.recordCleanup(p.paths[slot].Install(nil))
			p.carriers[slot] = nil
		}
	}
	p.mu.Lock()
	delete(p.visitors, id)
	p.lastUsed = time.Now()
	p.mu.Unlock()
}

type sharedServiceVisitor struct {
	*peer.DeliveryConn
	release func()
	once    sync.Once
	err     error
}

func (c *sharedServiceVisitor) Close() error {
	c.once.Do(func() { c.err = c.DeliveryConn.Close(); c.release() })
	return c.err
}
