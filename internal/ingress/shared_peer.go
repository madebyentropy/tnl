package ingress

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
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

type ingressPeerCarrier struct {
	relay  ingressv1.ServiceRelay
	header tunnelv1.ServiceForwardingHeader
}
type ingressPeerVisitor struct {
	ctx     context.Context
	cancel  context.CancelFunc
	reserve func(context.Context) error
	once    sync.Once
	result  error
}
type ingressPeer struct {
	owner       *Forwarder
	key         servicePeerKey
	id          string
	secret      [32]byte
	ctx         context.Context
	cancel      context.CancelFunc
	ready, done chan struct{}
	setupErr    error
	cleanupErr  error
	paths       [2]*peer.CarrierSlot
	packets     *peer.Endpoint
	transport   *peer.SessionTransport
	session     muxsession.Session
	connection  *quic.Conn
	streams     int
	direct      bool
	control     *tunnel.PeerControl
	workers     sync.WaitGroup
	gate        chan struct{}
	mu          sync.Mutex
	visitors    map[string]*ingressPeerVisitor
	carriers    [2]*ingressPeerCarrier
	revisions   [2]uint64
	lastUsed    time.Time
}

func (f *Forwarder) PeerSnapshot() observability.PeerSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	snapshot := observability.PeerSnapshot{Peers: int64(len(f.sharedPeers))}
	for _, p := range f.sharedPeers {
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
		var rejected *tunnel.ProtocolError
		if errors.As(p.setupErr, &rejected) && rejected.Code == tunnelv1.InvalidMessage && ctx.Err() == nil {
			var cleanup *tunnel.SessionCleanupError
			if !errors.As(p.setupErr, &cleanup) {
				return nil, errors.Join(errSharedPeerUnsupported, p.setupErr)
			}
		}
		return nil, &tunnel.OpeningError{Step: "open_publisher_peer", Err: p.setupErr}
	}
	result, err := p.openVisitor(ctx, h, reserve)
	var rejected *tunnel.ProtocolError
	if errors.As(err, &rejected) && rejected.Code == tunnelv1.CapacityExceeded && ctx.Err() == nil {
		return nil, errors.Join(errSharedPeerUnsupported, err)
	}
	return result, err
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
	return stream.Close()
}

func (p *ingressPeer) openCarrier(ctx context.Context, state ServicePeerState, relay ingressv1.ServiceRelay) error {
	slot := relay.ConnectionSlot
	p.revisions[slot]++
	h := p.header(state, relay, tunnelv1.ServicePeerCarrier, p.revisions[slot], "")
	outer, err := p.owner.openServiceRelay(ctx, relay, h, nil)
	if err != nil {
		return err
	}
	trust := p.owner.peerTLS.Clone()
	trust.ServerName = state.Hostname
	var installed tunnelv1.ServicePeerInstalled
	connection, err := peer.BootstrapCarrier(ctx, outer, trust, false, func(exchange io.ReadWriter) error {
		bootstrap, err := visitortoken.SignServicePeer(state.Key, h, p.secret)
		if err != nil {
			return err
		}
		if err = tunnelv1.WriteServicePeerBootstrap(exchange, bootstrap); err != nil {
			return err
		}
		installed, err = tunnelv1.ReadServicePeerInstalled(exchange)
		return err
	})
	if err != nil {
		return errors.Join(err, outer.Close())
	}
	p.mu.Lock()
	ids := make([]string, 0, len(p.visitors))
	for id := range p.visitors {
		ids = append(ids, id)
	}
	p.mu.Unlock()
	for _, id := range ids {
		reserve := h
		offer := *h.Peer
		offer.Mode = tunnelv1.ServicePeerReserve
		reserve.Peer = &offer
		reserve.VisitorConnectionID = id
		if err = p.command(ctx, reserve, relay); err != nil {
			return errors.Join(err, connection.Close())
		}
	}
	if !installed.Active {
		if p.control == nil {
			return errors.Join(ErrServiceAdmission, connection.Close())
		}
		if err = p.control.Request(ctx, tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlActivate, Header: &h}); err != nil {
			return errors.Join(err, connection.Close())
		}
	}
	if err = p.paths[slot].Install(&peer.StreamCarrier{Conn: connection}); err != nil {
		return errors.Join(err, connection.Close())
	}
	p.carriers[slot] = &ingressPeerCarrier{relay: relay, header: h}
	if p.transport == nil {
		p.streams = min(installed.Streams, p.owner.peerVisitorCapacity)
		p.direct = installed.Direct
		config, err := peer.ServiceSessionConfig(p.streams, true)
		if err != nil {
			return err
		}
		p.transport = peer.NewSessionTransport(p.packets)
		p.session, p.connection, err = p.transport.Dial(ctx, trust, config)
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *ingressPeer) serve() {
	defer p.owner.workers.Done()
	defer close(p.done)
	ready := false
	defer func() {
		p.cancel()
		if !ready {
			close(p.ready)
		}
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
	p.packets, err = peer.New(p.ctx, peer.Config{Key: p.secret, Role: 0, Binding: peer.BindingRevision{PairID: p.id, Generation: 1}, Paths: [2]peer.Carrier{p.paths[0], p.paths[1]}, Direct: direct, PathSelection: p.owner.peerMode})
	if err != nil {
		p.setupErr = err
		return
	}
	// the first carrier establishes QUIC; its setup owns no visitor identity.
	var failures error
	for _, relay := range state.Relays {
		if err = p.openCarrier(setup, state, relay); err != nil {
			failures = errors.Join(failures, err)
			if p.session != nil {
				break
			}
		}
		if p.session != nil {
			break
		}
	}
	if p.session == nil {
		p.setupErr = errors.Join(ErrServiceAdmission, failures)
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
	for _, relay := range state.Relays {
		if p.carriers[relay.ConnectionSlot] == nil {
			_ = p.openCarrier(setup, state, relay)
		}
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
	ticker := time.NewTicker(time.Second)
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
		select {
		case p.gate <- struct{}{}:
		case <-p.ctx.Done():
			return
		}
		for _, relay := range state.Relays {
			slot := relay.ConnectionSlot
			current := p.carriers[slot]
			call, cancel := context.WithTimeout(p.ctx, 2*time.Second)
			if current == nil || current.relay.PublisherConnectionId != relay.PublisherConnectionId || current.relay.RelayRunId != relay.RelayRunId || !p.packets.PathHealthy(slot) {
				_ = p.paths[slot].Install(nil)
				p.carriers[slot] = nil
				_ = p.openCarrier(call, state, relay)
			} else {
				h := p.header(state, relay, tunnelv1.ServicePeerRenew, current.header.Peer.Revision, "")
				proof, proofErr := visitortoken.SignServicePeer(state.Key, h, p.secret)
				if proofErr == nil && p.command(call, h, relay) == nil {
					_ = p.control.Request(call, tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlRenew, Header: &h, Proof: proof.Proof})
					current.header = h
				}
			}
			cancel()
		}
		<-p.gate
	}
}

func (p *ingressPeer) recordCleanup(err error) {
	if err != nil && !muxsession.NormalSessionCloseOnly(err) && !failure.Only(err, context.Cause(p.ctx)) {
		p.cleanupErr = errors.Join(p.cleanupErr, &tunnel.SessionCleanupError{Err: err})
	}
}

func (p *ingressPeer) controlRequest(ctx context.Context, m tunnelv1.PeerControlMessage) error {
	if m.Kind != tunnelv1.PeerControlCapacity {
		return ErrServiceAdmission
	}
	p.mu.Lock()
	v := p.visitors[m.VisitorConnectionID]
	p.mu.Unlock()
	if v == nil || v.reserve == nil {
		return ErrServiceAdmission
	}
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
	if p.visitors[h.VisitorConnectionID] != nil {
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
			if ctx.Err() == nil && !capacity && !errors.As(err, &cleanup) && (carrier != selected || !p.packets.PathHealthy(slot)) {
				_ = p.paths[slot].Install(nil)
				p.carriers[slot] = nil
				if carrier != selected {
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
	owned := false
	defer func() {
		if !owned {
			p.releaseVisitor(h.VisitorConnectionID, v)
		}
	}()
	h.Peer = &tunnelv1.ServicePeerOffer{Mode: tunnelv1.ServicePeerVisitor, PeerID: p.id, ServerName: h.Peer.ServerName}
	data, err := p.session.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	var finish muxsession.Stream
	defer func() {
		if !owned {
			_ = data.Reset(0)
			if finish != nil {
				_ = finish.Reset(0)
			}
		}
	}()
	until, _ := ctx.Deadline()
	if err = data.SetDeadline(until); err == nil {
		err = tunnelv1.WriteServiceForwardingHeader(data, h)
	}
	if err == nil {
		finish, err = p.session.OpenStream(ctx)
	}
	if err == nil {
		err = finish.SetDeadline(until)
	}
	if err == nil {
		err = tunnelv1.WriteServicePeerFinish(finish, tunnelv1.ServicePeerFinish{ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerFinishStream, PeerID: p.id, VisitorConnectionID: h.VisitorConnectionID})
	}
	for _, stream := range []muxsession.Stream{data, finish} {
		if err != nil {
			break
		}
		var frame tunnelv1.ReturnFrame
		frame, err = tunnelv1.ReadReturnFrame(stream)
		if err == nil && frame.Kind != tunnelv1.ReturnAccepted {
			err = &tunnel.ProtocolError{Code: frame.Code}
		}
	}
	if err != nil {
		return nil, &tunnel.OpeningError{Step: "admit_peer_visitor", Err: err}
	}
	if err = errors.Join(data.SetDeadline(time.Time{}), finish.SetDeadline(time.Time{})); err != nil {
		return nil, err
	}
	connection, err := peer.NewDeliveryConn(life, data, finish, false)
	if err != nil {
		return nil, err
	}
	owned = true
	return &sharedServiceVisitor{DeliveryConn: connection, release: func() { p.releaseVisitor(h.VisitorConnectionID, v) }}, nil
}

func (p *ingressPeer) releaseVisitor(id string, v *ingressPeerVisitor) {
	v.cancel()
	select {
	case p.gate <- struct{}{}:
	case <-p.ctx.Done():
		p.mu.Lock()
		delete(p.visitors, id)
		p.mu.Unlock()
		return
	}
	defer func() { <-p.gate }()
	for _, carrier := range p.carriers {
		if carrier == nil {
			continue
		}
		h := carrier.header
		offer := *h.Peer
		offer.Mode = tunnelv1.ServicePeerRelease
		h.Peer = &offer
		h.VisitorConnectionID = id
		call, finish := context.WithTimeout(p.ctx, time.Second)
		_ = p.command(call, h, carrier.relay)
		finish()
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
