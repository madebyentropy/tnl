package service

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

type publicPeerVisitor struct {
	data, finish muxsession.Stream
	header       tunnelv1.ServiceForwardingHeader
	ready        chan struct{}
	until        time.Time
	retiring     bool
}

// publicPeer belongs to the run, not a claimed relay or the first visitor.
// bootstrap proves an ingress delegation; each visitor still passes the existing
// source, TLS, policy, target, and capacity checks.
type publicPeer struct {
	bound        *Bound
	id           string
	ingress      tunnelv1.PublicServiceAdmission
	key          [32]byte
	ctx          context.Context
	cancel       context.CancelFunc
	packets      *peer.Endpoint
	paths        [2]*peer.CarrierSlot
	transport    *peer.SessionTransport
	listener     *peer.SessionListener
	direct       bool
	streams      int
	mu           sync.Mutex
	until        time.Time
	controlTime  time.Time
	controlStart time.Time
	carrierGates [2]chan struct{}
	revisions    [2]uint64
	session      muxsession.MeasuredSession
	observations publicPeerObservations
	control      *tunnel.PeerControl
	visitors     map[string]*publicPeerVisitor
	seen         map[string]time.Time
	workers      sync.WaitGroup
	done         chan struct{}
	cleanup      tunnel.PeerCleanup
}

func peerHeaderID(h tunnelv1.ServiceForwardingHeader) string {
	if h.Peer != nil && h.Peer.Mode == tunnelv1.ServicePeerVisitor {
		return h.Peer.PeerID
	}
	return ""
}
func (b *Bound) currentAdmission(ref tunnelv1.ServicePublisherConnectionRef, h tunnelv1.ServiceForwardingHeader) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.currentAdmissionLocked(ref, peerHeaderID(h))
}
func (b *Bound) currentAdmissionLocked(ref tunnelv1.ServicePublisherConnectionRef, id string) bool {
	if id == "" {
		return b.currentLocked(ref)
	}
	p := b.publicPeers[id]
	if b.closed || p == nil || p.ctx.Err() != nil || ref.ServiceID != b.prepared.Preparation.ServiceId || ref.ServiceRunID != b.prepared.Preparation.ServiceRunId || ref.RunNumber != uint64(b.prepared.Preparation.RunNumber) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.until.After(time.Now())
}

func (b *Bound) peerAuthorityTime() time.Time {
	if b.prepared.policy != nil {
		view, _, _ := b.prepared.policy.Current()
		return view.AuthorityTime(time.Now())
	}
	b.mu.Lock()
	observed, started := b.authorityObservedAt, b.authorityStartedAt
	b.mu.Unlock()
	if observed.IsZero() || started.IsZero() {
		return time.Time{}
	}
	return observed.Add(time.Since(started))
}

func (b *Bound) acceptPublicCarrier(setup context.Context, h tunnelv1.ServiceForwardingHeader, outer net.Conn, claimed *Claimed) error {
	if h.Peer == nil || h.Peer.Mode != tunnelv1.ServicePeerCarrier || h.Peer.ServerName != b.prepared.managedHostname && h.Peer.ServerName != b.prepared.runHostname {
		return ErrPrivateStream
	}
	var p *publicPeer
	var carrier peer.Carrier
	var leave func()
	defer func() {
		if leave != nil {
			leave()
		}
	}()
	connection, err := peer.BootstrapCarrier(setup, outer, &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != h.Peer.ServerName {
			return nil, ErrPrivateStream
		}
		return b.prepared.currentCertificate()
	}}, true, func(exchange io.ReadWriter) error {
		bootstrap, err := tunnelv1.ReadServicePeerBootstrap(exchange)
		if err != nil {
			return err
		}
		now := b.peerAuthorityTime()
		if now.IsZero() {
			return ErrPrivateStream
		}
		if err = visitortoken.VerifyServicePeer(b.prepared.sourceKey, h, bootstrap, now); err != nil {
			return err
		}
		b.mu.Lock()
		if !b.currentLocked(tunnel.ServiceForwardingRef(h)) || !b.drainUntil.IsZero() {
			b.mu.Unlock()
			return ErrPrivateStream
		}
		if b.publicPeers == nil {
			b.publicPeers = make(map[string]*publicPeer)
		}
		p = b.publicPeers[h.Peer.PeerID]
		if p == nil {
			live := 0
			for id, current := range b.publicPeers {
				select {
				case <-current.done:
					current.mu.Lock()
					expired := !current.until.After(time.Now())
					current.mu.Unlock()
					if expired {
						// done publishes the joined result. transfer it before
						// dropping replay evidence, once for this peer.
						b.publicPeerCleanupErr = errors.Join(b.publicPeerCleanupErr, current.cleanup.Err())
						delete(b.publicPeers, id)
					}
				default:
					live++
				}
			}
			resources := b.resourceLimits()
			// setup and retiring peers remain charged until their owners join.
			// visitor stream credit is independent of distinct peer admission.
			if live >= resources.IngressPeers {
				b.mu.Unlock()
				// only an authenticated, current ingress learns the rejection.
				// keep write failure alongside the admission result locally.
				return errors.Join(&tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded},
					tunnelv1.WriteServicePeerInstalled(exchange, tunnelv1.ServicePeerInstalled{Code: tunnelv1.CapacityExceeded}))
			}
			parent := b.runContext
			if parent == nil {
				parent = context.Background()
			}
			life, cancel := context.WithCancel(parent)
			p = &publicPeer{bound: b, id: h.Peer.PeerID, ingress: *h.PublicService, key: [32]byte(bootstrap.Key), ctx: life, cancel: cancel, direct: peer.HostUDP && b.peerSocket != nil && h.Peer.Direct && !b.connectivityOptions.DisableDirect,
				streams: resources.Streams + resources.HTTPPending, visitors: make(map[string]*publicPeerVisitor), seen: make(map[string]time.Time), done: make(chan struct{}),
				carrierGates: [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}}
			p.paths = [2]*peer.CarrierSlot{peer.NewCarrierSlot(), peer.NewCarrierSlot()}
			var direct *peer.CarrierSlot
			if p.direct {
				direct = peer.NewCarrierSlot()
			}
			// reserve before allocating the peer transport. a failed setup
			// still owns this charge until its physical cleanup has joined.
			b.publicPeers[p.id] = p
			p.packets, err = peer.New(life, peer.Config{
				Key: p.key, Role: 1, Binding: peer.ServiceBinding(p.id), ObservePacket: b.connectivityOptions.ObservePacket,
				Paths: [2]peer.Carrier{p.paths[0], p.paths[1]}, Direct: direct, PathSelection: b.pathSelection,
			})
			if err == nil {
				p.transport = peer.NewSocketSessionTransport(p.packets, b.peerSocket)
				var options *quic.Config
				options, err = peer.ServiceSessionConfig(p.streams, false)
				if err == nil {
					p.listener, err = p.transport.Listen(&tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
						if hello.ServerName != b.prepared.managedHostname && hello.ServerName != b.prepared.runHostname {
							return nil, ErrPrivateStream
						}
						return b.prepared.currentCertificate()
					}}, options)
				}
			}
			if err != nil {
				cancel()
				b.mu.Unlock()
				if p.transport != nil {
					p.cleanup.Record(p.ctx, p.transport.Close())
				}
				if p.packets != nil {
					p.cleanup.Record(p.ctx, p.packets.Close())
				}
				close(p.done)
				return errors.Join(err, p.cleanup.Err())
			}
			go p.serve()
		}
		b.mu.Unlock()
		// serialize each slot from revision acceptance through physical install.
		// another slot and the existing visitor streams remain independent.
		leave, err = p.enterCarrier(setup, h.ConnectionSlot)
		if err != nil {
			return err
		}
		now = b.peerAuthorityTime()
		if now.IsZero() {
			return ErrPrivateStream
		}
		if err = visitortoken.VerifyServicePeer(b.prepared.sourceKey, h, bootstrap, now); err != nil {
			return err
		}
		p.mu.Lock()
		valid := p.ctx.Err() == nil && p.key == [32]byte(bootstrap.Key) && p.ingress.IngressID == h.PublicService.IngressID && p.ingress.IngressRunID == h.PublicService.IngressRunID && p.ingress.IngressLeaseRevision == h.PublicService.IngressLeaseRevision &&
			h.Peer.Revision > p.revisions[h.ConnectionSlot] && (p.until.IsZero() || p.until.After(time.Now()))
		if valid {
			p.updateAuthorityLocked(*h.Peer.Authority, now)
			p.revisions[h.ConnectionSlot] = h.Peer.Revision
		}
		p.mu.Unlock()
		if !valid {
			return ErrPrivateStream
		}
		if err = tunnelv1.WriteServicePeerInstalled(exchange, tunnelv1.ServicePeerInstalled{Direct: p.direct, Streams: p.streams}); err != nil {
			return err
		}
		activation, err := tunnelv1.ReadServicePeerActivation(exchange)
		if err != nil {
			return err
		}
		if activation.PeerID != p.id || activation.Revision != h.Peer.Revision {
			return ErrPrivateStream
		}
		if err = p.carrierCurrent(setup, h); err != nil {
			return err
		}
		// retire and join the predecessor before the final authority check.
		// packet delivery starts only after bootstrap releases its TLS reader.
		if err = p.paths[h.ConnectionSlot].Install(nil); err != nil {
			return err
		}
		if err = p.carrierCurrent(setup, h); err != nil {
			return err
		}
		if claimed == nil {
			return ErrPrivateStream
		}
		slot, revision := h.ConnectionSlot, h.Peer.Revision
		carrier, err = claimed.packets.RegisterService(h, 1, b.connectivityOptions.ObservePacket, func(tunnelv1.PeerPacket) bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.ctx.Err() == nil && p.revisions[slot] == revision && p.until.After(time.Now())
		})
		if err != nil {
			return err
		}
		return tunnelv1.WriteReturnFrame(exchange, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted})
	})
	if err != nil {
		if carrier != nil {
			return errors.Join(err, peer.CloseCarrier(carrier))
		}
		return err
	}
	if err = p.carrierCurrent(setup, h); err != nil {
		return errors.Join(err, peer.CloseCarrier(carrier), connection.Close())
	}
	if err := p.paths[h.ConnectionSlot].Install(peer.BindServiceLifetime(carrier, connection)); err != nil {
		return err
	}
	p.observations.install(claimed, h, p.paths[h.ConnectionSlot])
	return nil
}

func (p *publicPeer) enterCarrier(ctx context.Context, slot uint8) (func(), error) {
	select {
	case p.carrierGates[slot] <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-p.ctx.Done():
		return nil, ErrPrivateStream
	}
	leave := sync.OnceFunc(func() { <-p.carrierGates[slot] })
	if ctx.Err() != nil || p.ctx.Err() != nil {
		leave()
		return nil, errors.Join(ErrPrivateStream, context.Cause(ctx), context.Cause(p.ctx))
	}
	return leave, nil
}

func (p *publicPeer) carrierCurrent(ctx context.Context, h tunnelv1.ServiceForwardingHeader) error {
	now := p.bound.peerAuthorityTime()
	local := time.Now()
	if ctx.Err() != nil || now.IsZero() || !h.ExpiresAt.After(local) || !h.ServingUntil.After(local) || h.Peer.Authority.ValidUntil <= now.Unix() {
		return errors.Join(ErrPrivateStream, context.Cause(ctx))
	}
	p.bound.mu.Lock()
	defer p.bound.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.bound.currentLocked(tunnel.ServiceForwardingRef(h)) || !p.bound.drainUntil.IsZero() ||
		p.ctx.Err() != nil || p.revisions[h.ConnectionSlot] != h.Peer.Revision || !p.until.After(time.Now()) {
		return ErrPrivateStream
	}
	return nil
}

func (p *publicPeer) updateAuthorityLocked(authority tunnelv1.VisitorSourceAuthority, now time.Time) {
	local := time.Now()
	// accepted control time keeps advancing with local elapsed time, even if
	// a later observation moves backward or the signed authority changes.
	if !p.controlStart.IsZero() {
		floor := p.controlTime.Add(local.Sub(p.controlStart))
		if now.Before(floor) {
			now = floor
		}
	}
	p.controlTime, p.controlStart = now, local
	p.until = local.Add(time.Unix(authority.ValidUntil, 0).Sub(now))
}
func (p *publicPeer) stop()        { p.cancel() }
func (p *publicPeer) Close() error { p.stop(); <-p.done; return p.cleanup.Err() }

func (p *publicPeer) serve() {
	defer close(p.done)
	var session muxsession.MeasuredSession
	var control *tunnel.PeerControl
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
			}
			p.mu.Lock()
			expired := !p.until.IsZero() && !p.until.After(time.Now())
			p.mu.Unlock()
			p.bound.mu.Lock()
			closed := p.bound.closed || !p.bound.drainUntil.IsZero() && !p.bound.drainUntil.After(time.Now())
			p.bound.mu.Unlock()
			if expired || closed {
				p.stop()
				return
			}
		}
	}()
	interrupted := make(chan struct{})
	stop := context.AfterFunc(p.ctx, func() {
		defer close(interrupted)
		p.cleanup.Record(p.ctx, p.listener.Close())
		p.cleanup.Record(p.ctx, p.transport.Close())
		p.cleanup.Record(p.ctx, p.packets.Close())
	})
	defer func() {
		p.stop()
		if !stop() {
			<-interrupted
		}
		if session != nil {
			p.cleanup.Record(p.ctx, session.Close())
		}
		if control != nil {
			p.cleanup.Record(p.ctx, control.CloseCleanup())
		}
		p.workers.Wait()
		<-watched
		p.cleanup.Record(p.ctx, p.listener.Close())
		p.cleanup.Record(p.ctx, p.transport.Close())
		p.cleanup.Record(p.ctx, p.packets.Close())
	}()
	setup, finish := context.WithTimeout(p.ctx, 10*time.Second)
	var connection *quic.Conn
	var err error
	session, connection, err = p.listener.Accept(setup)
	_ = p.listener.Close()
	if err != nil {
		finish()
		return
	}
	p.mu.Lock()
	p.session = session
	p.mu.Unlock()
	stream, err := session.AcceptStream(setup)
	if err == nil {
		until, _ := setup.Deadline()
		err = stream.SetDeadline(until)
	}
	if err == nil {
		err = tunnelv1.ReadServicePeerReady(stream)
	}
	if err == nil {
		err = tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted})
	}
	if err == nil {
		err = stream.SetDeadline(time.Time{})
	}
	if err == nil {
		control, err = tunnel.NewPeerControl(p.ctx, stream, peer.ServiceControlLimit(p.streams), p.controlRequest)
	}
	finish()
	if err != nil {
		return
	}
	p.mu.Lock()
	p.control = control
	p.mu.Unlock()
	p.workers.Go(func() {
		select {
		case <-control.Done():
			p.stop()
		case <-p.ctx.Done():
		}
	})
	if p.direct {
		connectivity := peer.NewConnectivity(p.bound.peerSocket, connection, p.packets, false, p.bound.connectivityOptions, nil)
		p.bound.mu.Lock()
		addresses := [2]string{p.bound.connections[0].RelayAddress, p.bound.connections[1].RelayAddress}
		p.bound.mu.Unlock()
		connectivity.SetBinding(p.packets.ServiceConnectivityBinding(addresses))
		p.workers.Go(func() {
			if err := connectivity.Serve(p.ctx); err != nil && p.ctx.Err() == nil {
				p.stop()
			}
		})
	}
	for {
		raw, err := session.AcceptStream(p.ctx)
		if err != nil {
			return
		}
		p.workers.Go(func() { p.introduce(raw) })
	}
}

func (p *publicPeer) controlRequest(ctx context.Context, m tunnelv1.PeerControlMessage) error {
	if m.Kind != tunnelv1.PeerControlRenew {
		return ErrPrivateStream
	}
	h := *m.Header
	if h.Peer.PeerID != p.id || h.PublicService.IngressID != p.ingress.IngressID || h.PublicService.IngressRunID != p.ingress.IngressRunID || h.PublicService.IngressLeaseRevision != p.ingress.IngressLeaseRevision {
		return ErrPrivateStream
	}
	now := p.bound.peerAuthorityTime()
	if now.IsZero() {
		return ErrPrivateStream
	}
	if err := visitortoken.VerifyServicePeer(p.bound.prepared.sourceKey, h, tunnelv1.ServicePeerBootstrap{Key: p.key[:], Proof: m.Proof}, now); err != nil {
		return err
	}
	p.mu.Lock()
	if !p.until.After(time.Now()) || p.ctx.Err() != nil {
		p.mu.Unlock()
		return ErrPrivateStream
	}
	p.updateAuthorityLocked(*h.Peer.Authority, now)
	p.mu.Unlock()
	if h.NetworkPath != nil && h.NetworkPath.Observation != nil {
		p.observations.observe(*h.NetworkPath.Observation)
	}
	return context.Cause(ctx)
}

func (p *publicPeer) recordVisitorCleanup(err error) {
	// retirement also returns ordinary admission and transport termination.
	// inspect every joined cause before discarding a stream-local result.
	if !publicVisitorRoutineError(err) {
		p.cleanup.Record(p.ctx, err)
	}
}

func (p *publicPeer) introduce(raw muxsession.Stream) {
	setup, finish := context.WithTimeout(p.ctx, 10*time.Second)
	defer finish()
	until, _ := setup.Deadline()
	reset := sync.OnceFunc(func() { p.recordVisitorCleanup(raw.Reset(0)) })
	if err := raw.SetDeadline(until); err != nil {
		reset()
		return
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(setup, func() { defer close(stopped); reset() })
	promoted := false
	defer func() {
		if !promoted && !stop() {
			<-stopped
		}
	}()
	h, f, err := tunnelv1.ReadServicePeerIntroduction(raw)
	if err != nil {
		reset()
		return
	}
	id, peerID := h.VisitorConnectionID, ""
	if f != nil {
		id, peerID = f.VisitorConnectionID, f.PeerID
	} else {
		peerID = h.Peer.PeerID
	}
	if peerID != p.id || f == nil && (h.ServiceID != p.bound.prepared.Preparation.ServiceId || h.ServiceRunID != p.bound.prepared.Preparation.ServiceRunId || h.RunNumber != uint64(p.bound.prepared.Preparation.RunNumber) ||
		h.PublicService.IngressID != p.ingress.IngressID || h.PublicService.IngressRunID != p.ingress.IngressRunID || h.PublicService.IngressLeaseRevision != p.ingress.IngressLeaseRevision) {
		reset()
		return
	}
	p.mu.Lock()
	now := time.Now()
	for seen, expiry := range p.seen {
		if !expiry.After(now) {
			delete(p.seen, seen)
		}
	}
	v := p.visitors[id]
	if _, seen := p.seen[id]; seen || v != nil && v.retiring || v == nil && len(p.visitors) >= p.streams {
		p.mu.Unlock()
		reset()
		return
	}
	created := v == nil
	if created {
		v = &publicPeerVisitor{ready: make(chan struct{}), until: until}
		p.visitors[id] = v
	}
	if f != nil {
		if v.finish != nil {
			p.mu.Unlock()
			reset()
			return
		}
		v.finish = raw
	} else {
		if v.data != nil {
			p.mu.Unlock()
			reset()
			return
		}
		v.data, v.header = raw, h
	}
	if v.data != nil && v.finish != nil {
		close(v.ready)
	}
	p.mu.Unlock()
	if created {
		p.workers.Go(func() { p.serveVisitor(id, v) })
	}
	if !stop() {
		<-stopped
		return
	}
	promoted = true
}

func (p *publicPeer) serveVisitor(id string, v *publicPeerVisitor) {
	timer := time.NewTimer(time.Until(v.until))
	defer timer.Stop()
	deliveryOwned := false
	defer func() {
		p.mu.Lock()
		v.retiring = true
		expiry := v.until
		if !v.header.ExpiresAt.IsZero() {
			expiry = v.header.ExpiresAt
		}
		if expiry.After(time.Now()) {
			p.seen[id] = expiry
		}
		data, finish := v.data, v.finish
		p.mu.Unlock()
		if !deliveryOwned {
			if data != nil {
				p.recordVisitorCleanup(data.Close())
			}
			if finish != nil {
				p.recordVisitorCleanup(finish.Close())
			}
		}
		// the peer's visitor slot remains charged until physical ownership joins.
		p.mu.Lock()
		delete(p.visitors, id)
		p.mu.Unlock()
	}()
	select {
	case <-v.ready:
	case <-timer.C:
		return
	case <-p.ctx.Done():
		return
	}
	h := v.header
	ref := tunnel.ServiceForwardingRef(h)
	reject := func(code tunnelv1.ErrorCode) error {
		return errors.Join(tunnelv1.WriteReturnFrame(v.data, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: code}), v.finish.Reset(0))
	}
	if !p.bound.current(ref) || !headerMatches(ref, h, time.Now()) {
		p.recordVisitorCleanup(reject(tunnelv1.StaleConnectionAssignment))
		return
	}
	life, cancel := context.WithCancel(p.ctx)
	defer cancel()
	delivery, err := p.visitorDelivery(life, id, v)
	if err != nil {
		p.recordVisitorCleanup(reject(tunnelv1.InvalidMessage))
		return
	}
	deliveryOwned = true
	ctx := withPeerPathSource(life, func() observability.NetworkPath { return p.networkPath(life, h) })
	serve, cleanup := p.bound.admitPublicVisitor(ctx, ref, h, delivery)
	p.recordVisitorCleanup(cleanup)
	if serve != nil {
		p.recordVisitorCleanup(serve())
	}
}

func (p *publicPeer) visitorDelivery(ctx context.Context, id string, v *publicPeerVisitor) (publicVisitorDelivery, error) {
	connection, err := peer.NewDeliveryConn(ctx, v.data, v.finish, true, p.packets.DeliveryDrainTimeout())
	if err != nil {
		return publicVisitorDelivery{}, err
	}
	// full close owns bounded half-close and completion. a preceding CloseWrite
	// would wait behind an active writer before that interruption can start.
	return publicVisitorDelivery{
		connection: connection, packets: p.packets,
		interrupt: connection.Abort,
		accept:    func() error { return acceptPublicPeerVisitor(v) },
		reject: func(code tunnelv1.ErrorCode) error {
			return errors.Join(tunnelv1.WriteReturnFrame(v.data, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: code}), v.finish.Reset(0))
		},
		reserveCapacity: func(call context.Context) error {
			return p.control.Request(call, tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlCapacity, VisitorConnectionID: id})
		},
	}, nil
}

func acceptPublicPeerVisitor(v *publicPeerVisitor) error {
	if err := tunnelv1.WriteReturnFrame(v.data, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted}); err != nil {
		return err
	}
	if err := tunnelv1.WriteReturnFrame(v.finish, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnAccepted}); err != nil {
		return err
	}
	return errors.Join(v.data.SetDeadline(time.Time{}), v.finish.SetDeadline(time.Time{}))
}
