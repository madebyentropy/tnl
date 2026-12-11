package service

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func publicPeerResourceFixture(t *testing.T) (publicCarrierFixture, context.Context) {
	t.Helper()
	f := newPublicCarrierFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	b := f.peer.bound
	b.runContext = ctx
	b.resources.IngressPeers, b.resources.Streams, b.resources.HTTPPending = 2, 8, 16
	b.publicPeers = make(map[string]*publicPeer)
	t.Cleanup(func() {
		cancel()
		b.mu.Lock()
		var peers []*publicPeer
		for _, p := range b.publicPeers {
			peers = append(peers, p)
		}
		b.mu.Unlock()
		for _, p := range peers {
			if err := p.Close(); err != nil {
				t.Error("close resource fixture peer", err)
			}
		}
	})
	return f, ctx
}

func nextPublicPeerResource(t *testing.T, f publicCarrierFixture) publicCarrierFixture {
	t.Helper()
	id, err := opaqueid.New(tunnelv1.IngressPeerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	offer := *f.header.Peer
	offer.PeerID = id
	f.header.Peer = &offer
	return f
}

func requirePublicPeerCapacity(t *testing.T, result publicCarrierResult) {
	t.Helper()
	var denied *tunnel.ProtocolError
	if result.connection != nil || !errors.As(result.err, &denied) || denied.Code != tunnelv1.CapacityExceeded {
		t.Fatal("distinct peer exhaustion lost capacity classification", result.err)
	}
}

func TestPublicPeerResourcesConcurrentSetupChargesDistinctPeers(t *testing.T) {
	f, ctx := publicPeerResourceFixture(t)
	type admission struct {
		fixture publicCarrierFixture
		err     error
	}
	const attempts = 9
	start, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	decided := make(chan admission, attempts)
	results := make(chan publicCarrierResult, attempts)
	for range attempts {
		next := nextPublicPeerResource(t, f)
		go func() {
			<-start
			staged := false
			result := <-next.open(ctx, 1, func(exchange io.ReadWriter) error {
				staged = true
				decided <- admission{fixture: next}
				<-release
				return activatePublicCarrier(exchange, next.header.Peer.PeerID, 1)
			})
			if !staged {
				decided <- admission{err: result.err}
			}
			results <- result
		}()
	}
	close(start)
	var admitted []publicCarrierFixture
	for range attempts {
		decision := claimedAwait(t, decided)
		if decision.err != nil {
			requirePublicPeerCapacity(t, publicCarrierResult{err: decision.err})
		} else {
			admitted = append(admitted, decision.fixture)
		}
	}
	b := f.peer.bound
	b.mu.Lock()
	count := len(b.publicPeers)
	for _, p := range b.publicPeers {
		if p.streams != 24 {
			t.Error("distinct peer budget changed visitor stream allowance", p.streams)
		}
	}
	b.mu.Unlock()
	if len(admitted) != 2 || count != 2 {
		t.Error("concurrent setup bypassed distinct peer admission", len(admitted), count)
	}
	unblock()
	for range attempts {
		result := claimedAwait(t, results)
		if result.connection == nil {
			requirePublicPeerCapacity(t, result)
		} else {
			t.Cleanup(func() { _ = result.connection.Close() })
			if result.err != nil {
				t.Fatal("admitted setup failed", result.err)
			}
		}
	}
	// refreshing an admitted peer does not consume another distinct-peer slot.
	if len(admitted) != 0 {
		next := admitted[0]
		result := claimedAwait(t, next.open(ctx, 2, func(exchange io.ReadWriter) error {
			return activatePublicCarrier(exchange, next.header.Peer.PeerID, 2)
		}))
		if result.err != nil {
			t.Fatal("full peer budget rejected an existing peer's carrier", result.err)
		}
		t.Cleanup(func() { _ = result.connection.Close() })
	}
}

func TestPublicPeerResourcesRetirementJoinsBeforeReuseAndKeepsSiblingLive(t *testing.T) {
	f, ctx := publicPeerResourceFixture(t)
	first, sibling := nextPublicPeerResource(t, f), nextPublicPeerResource(t, f)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	physical := &httpAdmissionTestConn{entered: make(chan struct{}), release: release}
	a := claimedAwait(t, first.open(ctx, 1, func(exchange io.ReadWriter) error {
		return activatePublicCarrier(exchange, first.header.Peer.PeerID, 1)
	}, func(conn net.Conn) net.Conn {
		physical.Conn = conn
		return &publicPeerCleanupStream{Conn: physical}
	}))
	if a.err != nil {
		t.Fatal(a.err)
	}
	defer a.connection.Close()
	b := claimedAwait(t, sibling.open(ctx, 1, func(exchange io.ReadWriter) error {
		return activatePublicCarrier(exchange, sibling.header.Peer.PeerID, 1)
	}))
	if b.err != nil {
		t.Fatal(b.err)
	}
	defer b.connection.Close()
	bound := f.peer.bound
	bound.mu.Lock()
	retiring := bound.publicPeers[first.header.Peer.PeerID]
	live := bound.publicPeers[sibling.header.Peer.PeerID]
	bound.mu.Unlock()
	joined := make(chan error, 1)
	go func() { joined <- retiring.Close() }()
	claimedAwait(t, physical.entered)
	next := nextPublicPeerResource(t, f)
	open := func(f publicCarrierFixture, revision uint64) publicCarrierResult {
		t.Helper()
		return claimedAwait(t, f.open(ctx, revision, func(exchange io.ReadWriter) error {
			return activatePublicCarrier(exchange, f.header.Peer.PeerID, revision)
		}))
	}
	requirePublicPeerCapacity(t, open(next, 1))
	select {
	case err := <-joined:
		t.Fatal("peer returned capacity before physical retirement joined", err)
	default:
	}
	repaired := open(sibling, 2)
	if repaired.err != nil || live.ctx.Err() != nil {
		t.Fatal("retirement or excess setup blocked an existing sibling", repaired.err)
	}
	defer repaired.connection.Close()
	unblock()
	if err := claimedAwait(t, joined); err != nil {
		t.Fatal("retirement cleanup failed", err)
	}
	reused := open(next, 1)
	if reused.err != nil {
		t.Fatal("joined retirement did not release distinct peer capacity", reused.err)
	}
	defer reused.connection.Close()
	if replay := open(first, 2); replay.err == nil {
		_ = replay.connection.Close()
		t.Fatal("retired peer identity reopened before its authority expired")
	}
	bound.mu.Lock()
	retained := bound.publicPeers[first.header.Peer.PeerID] == retiring
	sameSibling := bound.publicPeers[sibling.header.Peer.PeerID] == live
	bound.mu.Unlock()
	if !retained || !sameSibling {
		t.Fatal("reusing capacity evicted replay evidence or a live sibling")
	}
	requirePublicPeerCapacity(t, open(nextPublicPeerResource(t, f), 1))
}

func TestPublicPeerResourcesFailedTransportSetupReleasesJoinedCharge(t *testing.T) {
	f, ctx := publicPeerResourceFixture(t)
	bound := f.peer.bound
	bound.resources.Streams = 1 << 21 // HTTPPending puts the session above its wire bound.
	first := nextPublicPeerResource(t, f)
	failed := claimedAwait(t, first.open(ctx, 1, func(io.ReadWriter) error {
		t.Error("invalid transport resources reached carrier activation")
		return nil
	}))
	if failed.connection != nil || failed.err == nil {
		t.Fatal("invalid transport resource setup succeeded")
	}
	bound.mu.Lock()
	retired := bound.publicPeers[first.header.Peer.PeerID]
	bound.resources.Streams = 8
	bound.mu.Unlock()
	if retired == nil {
		t.Fatal("failed transport setup had no admission owner")
	}
	select {
	case <-retired.done:
	default:
		t.Fatal("failed setup returned before cleanup joined")
	}
	if retired.ctx.Err() == nil || retired.Close() != nil {
		t.Fatal("failed setup did not cancel and join its transport")
	}
	for range 2 {
		next := nextPublicPeerResource(t, f)
		result := claimedAwait(t, next.open(ctx, 1, func(exchange io.ReadWriter) error {
			return activatePublicCarrier(exchange, next.header.Peer.PeerID, 1)
		}))
		if result.err != nil {
			t.Fatal("failed setup leaked distinct peer capacity", result.err)
		}
		defer result.connection.Close()
	}
}
