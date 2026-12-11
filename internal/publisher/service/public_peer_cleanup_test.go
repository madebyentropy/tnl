package service

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type publicPeerCleanupStream struct {
	net.Conn
	once sync.Once
	err  error
}

func (s *publicPeerCleanupStream) CloseWrite() error { return nil }
func (s *publicPeerCleanupStream) Close() error {
	s.once.Do(func() { s.err = s.Conn.Close() })
	return s.err
}
func (s *publicPeerCleanupStream) Reset(uint32) error { return s.Close() }

func newPublicPeerCleanupOwner(t *testing.T) (*publicPeer, tunnelv1.ServiceForwardingHeader) {
	t.Helper()
	_, bound, ref, _ := privateFixture(t, "127.0.0.1:1")
	header := privateHeader(t, ref)
	id, err := opaqueid.New(tunnelv1.IngressPeerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	header.Peer = &tunnelv1.ServicePeerOffer{Mode: tunnelv1.ServicePeerVisitor, PeerID: id, ServerName: bound.prepared.managedHostname}
	ctx, cancel := context.WithCancel(t.Context())
	p := &publicPeer{bound: bound, id: id, ingress: *header.PublicService, ctx: ctx, cancel: cancel,
		until: time.Now().Add(time.Minute), streams: 1, visitors: make(map[string]*publicPeerVisitor),
		seen: make(map[string]time.Time), done: make(chan struct{})}
	bound.publicPeers = map[string]*publicPeer{id: p}
	return p, header
}

func startPublicPeerCleanupWorker(t *testing.T, p *publicPeer, work func()) {
	t.Helper()
	p.workers.Go(work)
	go func() { p.workers.Wait(); close(p.done) }()
	t.Cleanup(func() { p.cancel(); claimedAwait(t, p.done) })
}

func TestPublicPeerIntroductionJoinsAndRetainsResetCleanup(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(map[bool]string{false: "invalid-introduction", true: "canceled"}[canceled], func(t *testing.T) {
			p, _ := newPublicPeerCleanupOwner(t)
			client, server := net.Pipe()
			defer client.Close()
			independent := errors.New("introduction reset failed")
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			physical := &httpAdmissionTestConn{Conn: server, entered: make(chan struct{}), release: release, closeErr: errors.Join(context.Canceled, independent)}
			raw := &publicPeerCleanupStream{Conn: physical}
			startPublicPeerCleanupWorker(t, p, func() { p.introduce(raw) })
			if canceled {
				p.cancel()
			} else {
				_ = client.Close()
			}
			claimedAwait(t, physical.entered)
			select {
			case <-p.done:
				t.Fatal("introduction returned before physical reset joined")
			default:
			}
			unblock()
			claimedAwait(t, p.done)
			if err := p.Close(); !errors.Is(err, independent) {
				t.Fatal("peer close lost introduction cleanup", err)
			}
			if physical.closes.Load() != 1 {
				t.Fatal("introduction cleanup closed the stream more than once", physical.closes.Load())
			}
		})
	}
}

func TestPublicPeerUnpairedVisitorRetainsCapacityUntilPhysicalClose(t *testing.T) {
	p, header := newPublicPeerCleanupOwner(t)
	client, server := net.Pipe()
	defer client.Close()
	independent := errors.New("unpaired stream close failed")
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	physical := &httpAdmissionTestConn{Conn: server, entered: make(chan struct{}), release: release, closeErr: errors.Join(context.Canceled, independent)}
	v := &publicPeerVisitor{data: &publicPeerCleanupStream{Conn: physical}, header: header, ready: make(chan struct{}), until: time.Now().Add(time.Minute)}
	p.visitors[header.VisitorConnectionID] = v
	startPublicPeerCleanupWorker(t, p, func() { p.serveVisitor(header.VisitorConnectionID, v) })
	p.cancel()
	claimedAwait(t, physical.entered)
	p.mu.Lock()
	retained := p.visitors[header.VisitorConnectionID] == v
	p.mu.Unlock()
	unblock()
	claimedAwait(t, p.done)
	if !retained {
		t.Error("unpaired visitor returned peer capacity before its physical close")
	}
	if err := p.Close(); !errors.Is(err, independent) {
		t.Fatal("peer close lost unpaired stream cleanup", err)
	}
}

func TestPublicPeerRetiringUnpairedVisitorRejectsLateHalf(t *testing.T) {
	p, header := newPublicPeerCleanupOwner(t)
	client, server := net.Pipe()
	defer client.Close()
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	firstErr, lateErr := errors.New("expired finish cleanup"), errors.New("late data cleanup")
	physical := &httpAdmissionTestConn{Conn: server, entered: make(chan struct{}), release: release, closeErr: firstErr}
	v := &publicPeerVisitor{finish: &publicPeerCleanupStream{Conn: physical}, ready: make(chan struct{}), until: time.Now().Add(-time.Second)}
	p.visitors[header.VisitorConnectionID] = v
	startPublicPeerCleanupWorker(t, p, func() { p.serveVisitor(header.VisitorConnectionID, v) })
	claimedAwait(t, physical.entered)
	lateClient, lateServer := net.Pipe()
	defer lateClient.Close()
	latePhysical := &httpAdmissionTestConn{Conn: lateServer, entered: make(chan struct{}), closeErr: lateErr}
	late := &publicPeerCleanupStream{Conn: latePhysical}
	defer late.Close()
	p.workers.Go(func() { p.introduce(late) })
	_ = lateClient.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tunnelv1.WriteServiceForwardingHeader(lateClient, header); err != nil {
		t.Fatal(err)
	}
	claimedAwait(t, latePhysical.entered)
	unblock()
	claimedAwait(t, p.done)
	if err := p.Close(); !errors.Is(err, firstErr) || !errors.Is(err, lateErr) {
		t.Fatal("retiring visitor lost one half's physical cleanup", err)
	}
}

func TestPublicPeerVisitorRetirementJoinsAndRetainsCleanup(t *testing.T) {
	for _, protocol := range []config.ProtocolName{config.ProtocolTCP, config.ProtocolHTTP} {
		for _, mode := range []string{"routine", "physical-failure", "canceled", "capacity-denial", "capacity-cleanup"} {
			if protocol != config.ProtocolHTTP && (mode == "capacity-denial" || mode == "capacity-cleanup") {
				continue
			}
			t.Run(string(protocol)+"/"+mode, func(t *testing.T) {
				p, header := newPublicPeerCleanupOwner(t)
				p.bound.prepared.managedProtocol = protocol
				if protocol == config.ProtocolHTTP {
					header.PublicService.DestinationPort = 443
				}
				dataClient, dataServer := net.Pipe()
				defer dataClient.Close()
				finishClient, finishServer := net.Pipe()
				defer finishClient.Close()
				release := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var physicalErr, capacityErr error
				if mode == "physical-failure" || mode == "canceled" {
					physicalErr = errors.New("visitor physical close failed")
				}
				physical := &httpAdmissionTestConn{Conn: dataServer, entered: make(chan struct{}), release: release}
				if physicalErr != nil {
					physical.closeErr = errors.Join(context.Canceled, physicalErr)
				}
				v := &publicPeerVisitor{data: &publicPeerCleanupStream{Conn: physical}, finish: &publicPeerCleanupStream{Conn: finishServer},
					header: header, ready: make(chan struct{}), until: time.Now().Add(time.Minute)}
				close(v.ready)
				p.visitors[header.VisitorConnectionID] = v
				startPublicPeerCleanupWorker(t, p, func() { p.serveVisitor(header.VisitorConnectionID, v) })
				for _, client := range []net.Conn{dataClient, finishClient} {
					_ = client.SetDeadline(time.Now().Add(3 * time.Second))
					if frame, err := tunnelv1.ReadReturnFrame(client); err != nil || frame.Kind != tunnelv1.ReturnAccepted {
						t.Fatal("visitor was not accepted before cleanup", frame, err)
					}
				}
				var capacityDone chan error
				var finishCapacity func()
				if mode == "capacity-denial" || mode == "capacity-cleanup" {
					p.bound.mu.Lock()
					var admission *httpAdmission
					for _, owned := range p.bound.active {
						admission = owned.http
					}
					p.bound.mu.Unlock()
					if admission == nil {
						t.Fatal("missing owned HTTP admission")
					}
					if err := admission.verifySource(netip.MustParseAddr(header.SourceIP)); err != nil {
						t.Fatal(err)
					}
					entered, released := make(chan struct{}), make(chan struct{})
					finishCapacity = sync.OnceFunc(func() { close(released) })
					defer finishCapacity()
					decision := error(&tunnel.ProtocolError{Code: tunnelv1.CapacityExceeded})
					if mode == "capacity-cleanup" {
						capacityErr = errors.New("capacity exchange cleanup failed")
						decision = errors.Join(context.Canceled, decision, capacityErr)
					}
					capacityDone = make(chan error, 1)
					go func() {
						capacityDone <- admission.reserveCapacity(t.Context(), func(context.Context) error {
							close(entered)
							<-released
							return decision
						})
					}()
					claimedAwait(t, entered)
				}
				// EOF before metadata is an ordinary visitor failure, not cleanup.
				_ = dataClient.Close()
				_ = finishClient.Close()
				if mode == "canceled" {
					p.cancel()
				}
				claimedAwait(t, physical.entered)
				p.bound.mu.Lock()
				charged := p.bound.reservedStreams + p.bound.httpPending
				p.bound.mu.Unlock()
				p.mu.Lock()
				retained := p.visitors[header.VisitorConnectionID] == v
				p.mu.Unlock()
				if charged != 1 || !retained {
					t.Error("visitor returned capacity before physical close joined", charged, retained)
				}
				unblock()
				if finishCapacity != nil {
					p.bound.mu.Lock()
					charged = p.bound.reservedStreams
					p.bound.mu.Unlock()
					if charged != 1 {
						t.Error("visitor returned capacity before its capacity exchange joined", charged)
					}
					finishCapacity()
					claimedAwait(t, capacityDone)
				}
				claimedAwait(t, p.done)
				result := p.Close()
				for _, want := range []error{physicalErr, capacityErr} {
					if want != nil && !errors.Is(result, want) {
						t.Error("peer close lost independent visitor cleanup", want, result)
					}
				}
				if physicalErr == nil && capacityErr == nil && result != nil {
					t.Error("routine visitor failure became peer cleanup", result)
				}
				if errors.Is(result, ErrPrivateStream) {
					t.Error("application failure was recorded as physical cleanup", result)
				}
				p.bound.mu.Lock()
				charged = p.bound.reservedStreams + p.bound.httpPending
				active := len(p.bound.active)
				p.bound.mu.Unlock()
				if charged != 0 || active != 0 || len(p.visitors) != 0 || physical.closes.Load() != 1 {
					t.Fatal("joined visitor did not return its exact resources", charged, active, len(p.visitors), physical.closes.Load())
				}
			})
		}
	}
}
