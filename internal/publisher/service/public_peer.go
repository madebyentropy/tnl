package service

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	quic "github.com/quic-go/quic-go"
)

type publicPeerCarrier struct {
	header tunnelv1.ServiceForwardingHeader
	conn   net.Conn
}
type publicPeerVisitor struct {
	data, finish muxsession.Stream
	header       tunnelv1.ServiceForwardingHeader
	ready        chan struct{}
	until        time.Time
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
	authorityMAC [32]byte
	pending      [2]*publicPeerCarrier
	installing   [2]chan struct{}
	revisions    [2]uint64
	session      muxsession.Session
	control      *tunnel.PeerControl
	visitors     map[string]*publicPeerVisitor
	seen         map[string]time.Time
	workers      sync.WaitGroup
	done         chan struct{}
	cleanupMu    sync.Mutex
	cleanupErr   error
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

func (b *Bound) acceptPublicCarrier(setup context.Context, h tunnelv1.ServiceForwardingHeader, outer net.Conn) error {
	if h.Peer == nil || h.Peer.Mode != tunnelv1.ServicePeerCarrier || h.Peer.ServerName != b.prepared.managedHostname && h.Peer.ServerName != b.prepared.runHostname {
		return ErrPrivateStream
	}
	var p *publicPeer
	var active bool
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
						delete(b.publicPeers, id)
					}
				default:
					live++
				}
			}
			resources := b.resourceLimits()
			if live >= resources.Streams+resources.HTTPPending {
				b.mu.Unlock()
				return ErrPrivateStream
			}
			parent := b.runContext
			if parent == nil {
				parent = context.Background()
			}
			life, cancel := context.WithCancel(parent)
			p = &publicPeer{bound: b, id: h.Peer.PeerID, ingress: *h.PublicService, key: [32]byte(bootstrap.Key), ctx: life, cancel: cancel, direct: peer.HostUDP && b.peerSocket != nil && h.Peer.Direct && !b.connectivityOptions.DisableDirect,
				streams: resources.Streams + resources.HTTPPending, visitors: make(map[string]*publicPeerVisitor), seen: make(map[string]time.Time), done: make(chan struct{})}
			p.paths = [2]*peer.CarrierSlot{peer.NewCarrierSlot(), peer.NewCarrierSlot()}
			var direct *peer.CarrierSlot
			if p.direct {
				direct = peer.NewCarrierSlot()
			}
			p.packets, err = peer.New(life, peer.Config{Key: p.key, Role: 1, Binding: peer.BindingRevision{PairID: p.id, Generation: 1}, Paths: [2]peer.Carrier{p.paths[0], p.paths[1]}, Direct: direct, PathSelection: b.pathSelection})
			if err == nil {
				p.transport = peer.NewSessionTransport(p.packets)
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
					_ = p.transport.Close()
				}
				if p.packets != nil {
					_ = p.packets.Close()
				}
				return err
			}
			b.publicPeers[p.id] = p
			go p.serve()
		}
		b.mu.Unlock()
		p.mu.Lock()
		valid := p.ctx.Err() == nil && p.key == [32]byte(bootstrap.Key) && p.ingress.IngressID == h.PublicService.IngressID && p.ingress.IngressRunID == h.PublicService.IngressRunID && p.ingress.IngressLeaseRevision == h.PublicService.IngressLeaseRevision &&
			h.Peer.Revision > p.revisions[h.ConnectionSlot] && (p.until.IsZero() || p.until.After(time.Now()))
		if valid {
			p.updateAuthorityLocked(*h.Peer.Authority, now)
			p.revisions[h.ConnectionSlot] = h.Peer.Revision
			if p.installing[h.ConnectionSlot] != nil {
				close(p.installing[h.ConnectionSlot])
			}
			p.installing[h.ConnectionSlot] = make(chan struct{})
			active = p.session == nil
		}
		p.mu.Unlock()
		if !valid {
			return ErrPrivateStream
		}
		return tunnelv1.WriteServicePeerInstalled(exchange, tunnelv1.ServicePeerInstalled{Direct: p.direct, Streams: p.streams, Active: active})
	})
	if err != nil {
		return err
	}
	carrier := &publicPeerCarrier{header: h, conn: connection}
	p.mu.Lock()
	if p.ctx.Err() != nil || p.revisions[h.ConnectionSlot] != h.Peer.Revision {
		p.mu.Unlock()
		return connection.Close()
	}
	old := p.pending[h.ConnectionSlot]
	p.pending[h.ConnectionSlot] = carrier
	if p.installing[h.ConnectionSlot] != nil {
		close(p.installing[h.ConnectionSlot])
		p.installing[h.ConnectionSlot] = nil
	}
	p.mu.Unlock()
	if old != nil {
		_ = old.conn.Close()
	}
	if active {
		return p.activate(h)
	}
	return nil
}

func (p *publicPeer) activate(h tunnelv1.ServiceForwardingHeader) error {
	p.mu.Lock()
	carrier := p.pending[h.ConnectionSlot]
	if carrier == nil || carrier.header.Peer.Revision != h.Peer.Revision || p.ctx.Err() != nil {
		p.mu.Unlock()
		return ErrPrivateStream
	}
	p.pending[h.ConnectionSlot] = nil
	p.mu.Unlock()
	if !p.bound.current(tunnel.ServiceForwardingRef(h)) {
		_ = carrier.conn.Close()
		return ErrPrivateStream
	}
	return p.paths[h.ConnectionSlot].Install(&peer.StreamCarrier{Conn: carrier.conn})
}

func (p *publicPeer) activateWhenInstalled(ctx context.Context, h tunnelv1.ServiceForwardingHeader) error {
	if h.Peer.PeerID != p.id || h.PublicService.IngressID != p.ingress.IngressID || h.PublicService.IngressRunID != p.ingress.IngressRunID || h.PublicService.IngressLeaseRevision != p.ingress.IngressLeaseRevision {
		return ErrPrivateStream
	}
	for {
		p.mu.Lock()
		revision, installed := p.revisions[h.ConnectionSlot], p.installing[h.ConnectionSlot]
		p.mu.Unlock()
		if revision != h.Peer.Revision {
			return ErrPrivateStream
		}
		if installed == nil {
			return p.activate(h)
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-p.ctx.Done():
			return ErrPrivateStream
		case <-installed:
		}
	}
}

func (p *publicPeer) updateAuthorityLocked(authority tunnelv1.VisitorSourceAuthority, now time.Time) {
	until := time.Now().Add(time.Unix(authority.ValidUntil, 0).Sub(now))
	mac := [32]byte(authority.MAC)
	if p.authorityMAC == mac && !p.until.IsZero() && p.until.Before(until) {
		until = p.until
	}
	p.until, p.authorityMAC = until, mac
}
func (p *publicPeer) stop()        { p.cancel() }
func (p *publicPeer) Close() error { p.stop(); <-p.done; return p.cleanupErr }

func (p *publicPeer) recordCleanup(err error) {
	if err != nil && !muxsession.NormalSessionCloseOnly(err) && !failure.Only(err, context.Cause(p.ctx)) {
		p.cleanupMu.Lock()
		p.cleanupErr = errors.Join(p.cleanupErr, &tunnel.SessionCleanupError{Err: err})
		p.cleanupMu.Unlock()
	}
}

func (p *publicPeer) serve() {
	defer close(p.done)
	var session muxsession.Session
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
		p.recordCleanup(p.listener.Close())
		p.recordCleanup(p.transport.Close())
		p.recordCleanup(p.packets.Close())
	})
	defer func() {
		p.stop()
		if !stop() {
			<-interrupted
		}
		if session != nil {
			p.recordCleanup(session.Close())
		}
		if control != nil {
			p.recordCleanup(control.CloseCleanup())
		}
		p.workers.Wait()
		<-watched
		p.recordCleanup(p.listener.Close())
		p.recordCleanup(p.transport.Close())
		p.recordCleanup(p.packets.Close())
		p.mu.Lock()
		for _, pending := range p.pending {
			if pending != nil {
				p.recordCleanup(pending.conn.Close())
			}
		}
		p.mu.Unlock()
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
		control, err = tunnel.NewPeerControl(p.ctx, stream, p.streams+3, p.controlRequest)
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
		connectivity.SetBinding(peer.ConnectivityBinding{Revision: peer.BindingRevision{PairID: p.id, Generation: 1}, DeliveryID: base64.RawURLEncoding.EncodeToString(p.key[:16]), RelayAddresses: addresses})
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
	if m.Kind == tunnelv1.PeerControlActivate {
		return p.activateWhenInstalled(ctx, *m.Header)
	}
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
	return context.Cause(ctx)
}

func (p *publicPeer) introduce(raw muxsession.Stream) {
	setup, finish := context.WithTimeout(p.ctx, 10*time.Second)
	defer finish()
	until, _ := setup.Deadline()
	_ = raw.SetDeadline(until)
	stopped := make(chan struct{})
	stop := context.AfterFunc(setup, func() { defer close(stopped); _ = raw.Reset(0) })
	promoted := false
	defer func() {
		if !promoted && !stop() {
			<-stopped
		}
	}()
	h, f, err := tunnelv1.ReadServicePeerIntroduction(raw)
	if err != nil {
		_ = raw.Reset(0)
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
		_ = raw.Reset(0)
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
	if _, seen := p.seen[id]; seen || v == nil && len(p.visitors) >= p.streams {
		p.mu.Unlock()
		_ = raw.Reset(0)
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
			_ = raw.Reset(0)
			return
		}
		v.finish = raw
	} else {
		if v.data != nil {
			p.mu.Unlock()
			_ = raw.Reset(0)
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
	defer func() {
		p.mu.Lock()
		delete(p.visitors, id)
		expiry := v.until
		if !v.header.ExpiresAt.IsZero() {
			expiry = v.header.ExpiresAt
		}
		if expiry.After(time.Now()) {
			p.seen[id] = expiry
		}
		data, finish := v.data, v.finish
		p.mu.Unlock()
		if data != nil {
			_ = data.Close()
		}
		if finish != nil {
			_ = finish.Close()
		}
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
	reject := func(code tunnelv1.ErrorCode) {
		_ = tunnelv1.WriteReturnFrame(v.data, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: code})
		_ = v.finish.Reset(0)
	}
	if !p.bound.current(ref) || !headerMatches(ref, h, time.Now()) {
		reject(tunnelv1.StaleConnectionAssignment)
		return
	}
	life, cancel := context.WithCancel(p.ctx)
	defer cancel()
	connection, err := peer.NewDeliveryConn(life, v.data, v.finish, true)
	if err != nil {
		reject(tunnelv1.InvalidMessage)
		return
	}
	reserve := func(ctx context.Context) error {
		return p.control.Request(ctx, tunnelv1.PeerControlMessage{Kind: tunnelv1.PeerControlCapacity, VisitorConnectionID: id})
	}
	ctx := context.WithValue(life, publisherTransportKey{}, publisherPathSource{rtt: nil})
	if p.bound.prepared.managedProtocol == config.ProtocolHTTP {
		diagnostic := publicVisitorDiagnostic{started: time.Now(), step: "reserve", header: h, summaryBudget: p.bound.diagnosticBudget}
		ctx = context.WithValue(ctx, publicVisitorDiagnosticKey{}, &diagnostic)
		owned, code := p.bound.reserveHTTP(ctx, ref, connection, h)
		if owned == nil {
			reject(code)
			diagnostic.finish(ctx, &tunnel.ProtocolError{Code: code})
			_ = connection.Close()
			return
		}
		defer owned.http.retire()
		if err = acceptPublicPeerVisitor(v); err != nil {
			diagnostic.finish(ctx, err)
			return
		}
		diagnostic.step = "serve"
		err = p.bound.serveBody(owned.http.ctx, ref, owned, h, func(context.Context) error { return connection.CloseWrite() }, reserve, owned)
		diagnostic.finish(ctx, err)
	} else {
		release, ok := p.bound.reserveStream(ref)
		if !ok {
			reject(tunnelv1.CapacityExceeded)
			_ = connection.Close()
			return
		}
		defer release()
		defer connection.Close()
		if err = acceptPublicPeerVisitor(v); err != nil {
			return
		}
		_ = p.bound.serveBody(ctx, ref, connection, h, func(context.Context) error { return connection.CloseWrite() }, reserve, nil)
	}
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
