package relay

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierReserveBatchIsAtomicAndIdempotent(t *testing.T) {
	f := newPeerReservationsFixture(3)
	ids := relayBatchVisitorIDs(5)
	f.reserve(t, true, ids[0])
	f.reserve(t, true, ids[:3]...)
	f.assert(t, ids[:3]...)
	// a full relay still accepts a replay of its current reservations.
	f.reserve(t, true, ids[2], ids[0], ids[1])
	f.assert(t, ids[:3]...)
	f.release(ids[1])
	f.release(ids[1])
	f.assert(t, ids[0], ids[2])

	// the first new ID fits, the second does not. rollback must preserve both
	// the earlier single reservation and the earlier successful batch.
	f.reserve(t, false, ids[0], ids[3], ids[4])
	f.assert(t, ids[0], ids[2])
	f.reserve(t, true, ids[0], ids[3])
	f.assert(t, ids[0], ids[2], ids[3])
	for _, id := range []string{ids[0], ids[2], ids[3]} {
		f.release(id)
	}
	f.assert(t)
}

func TestPublicPeerCarrierReserveBatchBoundIsNotVisitorCapacity(t *testing.T) {
	ids := relayBatchVisitorIDs(tunnelv1.MaxServicePeerReserveBatchIDs + 1)
	f := newServicePeerBatchFixture(t, len(ids))
	metrics := observability.New("relay")
	defer metrics.Shutdown(t.Context())
	f.acceptor.observer = metrics
	f.command(t, f.batch(ids[:tunnelv1.MaxServicePeerReserveBatchIDs]...), "")
	f.command(t, f.batch(ids[tunnelv1.MaxServicePeerReserveBatchIDs:]...), "")
	f.assertReservations(t, ids...)
	f.command(t, f.batch(ids[:tunnelv1.MaxServicePeerReserveBatchIDs]...), "")
	f.assertReservations(t, ids...)
	assertRelayOperation(t, metrics, "RelayReservePeerVisitors", "success", 3)
	assertRelayOperation(t, metrics, "RelayPeerCommand", "success", 0)
}

func TestPublicPeerCarrierReserveBatchesCannotPartiallyInterleave(t *testing.T) {
	f := newPeerReservationsFixture(3)
	ids := relayBatchVisitorIDs(5)
	f.reserve(t, true, ids[0])
	batches := [][]string{{ids[0], ids[1], ids[2]}, {ids[0], ids[3], ids[4]}}
	start := make(chan struct{})
	var workers sync.WaitGroup
	accepted := make([]bool, len(batches))
	for i, batch := range batches {
		workers.Go(func() {
			<-start
			accepted[i] = f.carrier.applyCommand(f.acceptor, f.command(tunnelv1.ServicePeerReserveBatch, batch)) == ""
		})
	}
	close(start)
	workers.Wait()
	winner := -1
	for i, ok := range accepted {
		if ok {
			if winner != -1 {
				t.Fatal("both competing batches exceeded process capacity")
			}
			winner = i
		}
	}
	if winner == -1 {
		t.Fatal("neither complete batch acquired the available capacity")
	}
	f.assert(t, batches[winner]...)
}

type peerReservationsFixture struct {
	acceptor *ForwardingAcceptor
	carrier  *servicePeerCarrier
	charged  int
	header   tunnelv1.ServiceForwardingHeader
}

func newPeerReservationsFixture(capacity int) *peerReservationsFixture {
	f := &peerReservationsFixture{}
	now := time.Now()
	f.header = servicePeerTestHeader(now)
	lease := relayv1.RelayLease{RelayServiceId: f.header.RelayServiceID, RelayId: f.header.RelayID, RelayRunId: f.header.RelayRunID,
		RelayLeaseRevision: int64(f.header.RelayLeaseRevision), ServingUntil: f.header.ServingUntil}
	f.acceptor = &ForwardingAcceptor{streams: make(chan struct{}, capacity),
		now: func() time.Time { return now }, currentLease: func() relayv1.RelayLease { return lease },
		streamsDelta: func(delta int) { f.charged += delta }, capacityRejected: func() {}}
	connection := &serviceConnection{paths: newStreamLifetime(nil), ref: tunnel.ServiceForwardingRef(f.header), lease: lease}
	f.carrier = &servicePeerCarrier{connection: connection, visitors: make(map[string]struct{}), header: f.header, revision: f.header.Peer.Revision}
	f.acceptor.registry = &ServiceRegistry{connections: map[string]*serviceConnection{connection.ref.PublisherConnectionID: connection}}
	return f
}

func (f *peerReservationsFixture) command(mode tunnelv1.ServicePeerMode, ids []string) tunnelv1.ServiceForwardingHeader {
	h := f.header
	offer := *h.Peer
	offer.Mode = mode
	if mode == tunnelv1.ServicePeerReserveBatch {
		offer.VisitorConnectionIDs = ids
	} else {
		h.VisitorConnectionID = ids[0]
	}
	h.Peer = &offer
	return h
}

func (f *peerReservationsFixture) reserve(t *testing.T, want bool, ids ...string) {
	t.Helper()
	mode := tunnelv1.ServicePeerReserve
	if len(ids) > 1 {
		mode = tunnelv1.ServicePeerReserveBatch
	}
	code := f.carrier.applyCommand(f.acceptor, f.command(mode, ids))
	if got := code == ""; got != want || !want && code != tunnelv1.CapacityExceeded {
		t.Fatalf("reservation accepted=%t want=%t", got, want)
	}
}

func (f *peerReservationsFixture) release(id string) {
	f.carrier.applyCommand(f.acceptor, f.command(tunnelv1.ServicePeerRelease, []string{id}))
}

func (f *peerReservationsFixture) assert(t *testing.T, ids ...string) {
	t.Helper()
	f.carrier.mu.Lock()
	defer f.carrier.mu.Unlock()
	if len(f.carrier.visitors) != len(ids) || len(f.acceptor.streams) != len(ids) ||
		f.carrier.connection.peerReserved.Load() != int64(len(ids)) || f.charged != len(ids) {
		t.Fatal("reservation map, process capacity, publisher load, and metric charges differ")
	}
	for id := range f.carrier.visitors {
		if !slices.Contains(ids, id) {
			t.Fatal("reservation set changed")
		}
	}
	if _, load := f.acceptor.registry.Load(); load != int64(len(ids)) {
		t.Fatal("registry load differs from charged reservations", load)
	}
}

func TestPublicPeerCarrierReserveBatchRequiresCurrentCarrierAndLease(t *testing.T) {
	for name, change := range map[string]func(*servicePeerBatchFixture, *tunnelv1.ServiceForwardingHeader){
		"revision":         func(_ *servicePeerBatchFixture, h *tunnelv1.ServiceForwardingHeader) { h.Peer.Revision++ },
		"command deadline": func(f *servicePeerBatchFixture, h *tunnelv1.ServiceForwardingHeader) { h.ExpiresAt = f.now },
		"carrier deadline": func(f *servicePeerBatchFixture, _ *tunnelv1.ServiceForwardingHeader) {
			f.carrier.header.ExpiresAt = f.now
		},
		"command lease": func(f *servicePeerBatchFixture, h *tunnelv1.ServiceForwardingHeader) { h.ServingUntil = f.now },
		"carrier lease": func(f *servicePeerBatchFixture, _ *tunnelv1.ServiceForwardingHeader) {
			f.carrier.header.ServingUntil = f.now
		},
		"current lease":  func(f *servicePeerBatchFixture, _ *tunnelv1.ServiceForwardingHeader) { f.lease.ServingUntil = f.now },
		"relay revision": func(_ *servicePeerBatchFixture, h *tunnelv1.ServiceForwardingHeader) { h.RelayLeaseRevision++ },
		"assignment revision": func(_ *servicePeerBatchFixture, h *tunnelv1.ServiceForwardingHeader) {
			h.ConnectionAssignmentRevision++
		},
		"closed carrier": func(f *servicePeerBatchFixture, _ *tunnelv1.ServiceForwardingHeader) { f.carrier.closed = true },
		"restarted ingress": func(_ *servicePeerBatchFixture, h *tunnelv1.ServiceForwardingHeader) {
			admission, authority := *h.PublicService, *h.Peer.Authority
			admission.IngressRunID, authority.IngressRunID = "ir_bbbbbbbbbbbbbbbbbbbbbb", "ir_bbbbbbbbbbbbbbbbbbbbbb"
			h.PublicService, h.Peer.Authority = &admission, &authority
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newServicePeerBatchFixture(t, 3)
			ids := relayBatchVisitorIDs(3)
			f.command(t, f.batch(ids[0]), "")
			h := f.batch(ids...)
			change(f, &h)
			f.command(t, h, tunnelv1.StaleConnectionAssignment)
			f.assertReservations(t, ids[0])
		})
	}
}

type servicePeerBatchFixture struct {
	*servicePeerCleanupFixture
	carrier *servicePeerCarrier
	now     time.Time
	lease   relayv1.RelayLease
}

func newServicePeerBatchFixture(t *testing.T, capacity int) *servicePeerBatchFixture {
	t.Helper()
	f := &servicePeerBatchFixture{servicePeerCleanupFixture: newServicePeerCleanupFixture(t), now: time.Now()}
	f.lease = f.acceptor.currentLease()
	f.acceptor.currentLease = func() relayv1.RelayLease { return f.lease }
	f.acceptor.now = func() time.Time { return f.now }
	f.acceptor.streams = make(chan struct{}, capacity)
	h := f.request.Header
	connection, ok := f.acceptor.registry.candidate(h, f.lease, f.now)
	if !ok {
		t.Fatal("batch fixture has no current publisher")
	}
	f.carrier = &servicePeerCarrier{header: h, connection: connection, visitors: make(map[string]struct{}), changed: make(chan struct{}), revision: h.Peer.Revision}
	key := servicePeerCarrierKey{f.request.OwnerSession(), h.Peer.PeerID, h.ConnectionSlot}
	f.acceptor.peers = map[servicePeerCarrierKey]*servicePeerCarrier{key: f.carrier}
	return f
}

func (f *servicePeerBatchFixture) batch(ids ...string) tunnelv1.ServiceForwardingHeader {
	h := f.request.Header
	offer := *h.Peer
	offer.Mode, offer.VisitorConnectionIDs = tunnelv1.ServicePeerReserveBatch, ids
	h.Peer = &offer
	return h
}

func (f *servicePeerBatchFixture) command(t *testing.T, h tunnelv1.ServiceForwardingHeader, want tunnelv1.ErrorCode) {
	t.Helper()
	incoming, stream := decodeServicePeerCommand(t, f.servicePeerCleanupFixture, h)
	if err := f.acceptor.forwardPeerCarrier(t.Context(), incoming, f.packets); err != nil {
		t.Fatal(err)
	}
	assertServicePeerCommandReply(t, stream, want)
}

func (f *servicePeerBatchFixture) assertReservations(t *testing.T, ids ...string) {
	t.Helper()
	f.carrier.mu.Lock()
	defer f.carrier.mu.Unlock()
	if len(f.carrier.visitors) != len(ids) || len(f.acceptor.streams) != len(ids) || f.carrier.connection.peerReserved.Load() != int64(len(ids)) {
		t.Fatalf("reservation accounting differs: visitors=%d slots=%d publisher=%d want=%d",
			len(f.carrier.visitors), len(f.acceptor.streams), f.carrier.connection.peerReserved.Load(), len(ids))
	}
	for _, id := range ids {
		if _, ok := f.carrier.visitors[id]; !ok {
			t.Fatal("lost an earlier reservation", id)
		}
	}
	if _, streams := f.acceptor.registry.Load(); streams != int64(len(ids)) {
		t.Fatal("registry load differs from charged reservations", streams)
	}
}

func relayBatchVisitorIDs(count int) []string {
	ids := make([]string, count)
	for i := range ids {
		ids[i] = fmt.Sprintf("vc_%022d", i)
	}
	return ids
}
