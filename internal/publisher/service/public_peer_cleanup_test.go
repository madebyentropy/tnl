package service

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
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
	// shared admission owns the full retirement matrix. these compositions keep
	// peer-map credit, paired completion streams and both protocol worker owners.
	t.Run("tcp/canceled", func(t *testing.T) {
		testPublicVisitorRetirement(t, config.ProtocolTCP, "canceled", true)
	})
	t.Run("http/capacity-cleanup", func(t *testing.T) {
		testPublicVisitorRetirement(t, config.ProtocolHTTP, "capacity-cleanup", true)
	})
}
