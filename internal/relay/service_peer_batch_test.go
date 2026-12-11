package relay

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierReserveBatchIsAtomicAndIdempotent(t *testing.T) {
	f := newServicePeerBatchFixture(t, 3)
	ids := relayBatchVisitorIDs(5)
	single := f.request.Header
	offer := *single.Peer
	offer.Mode = tunnelv1.ServicePeerReserve
	single.Peer, single.VisitorConnectionID = &offer, ids[0]
	f.command(t, single, "")
	f.command(t, f.batch(ids[:3]...), "")
	f.assertReservations(t, ids[:3]...)
	// a full relay still accepts a replay of its current reservations.
	f.command(t, f.batch(ids[2], ids[0], ids[1]), "")
	f.assertReservations(t, ids[:3]...)
	offer.Mode = tunnelv1.ServicePeerRelease
	single.VisitorConnectionID = ids[1]
	f.command(t, single, "")
	f.assertReservations(t, ids[0], ids[2])

	// the first new ID fits, the second does not. rollback must preserve both
	// the earlier single reservation and the earlier successful batch.
	f.command(t, f.batch(ids[0], ids[3], ids[4]), tunnelv1.CapacityExceeded)
	f.assertReservations(t, ids[0], ids[2])
	f.command(t, f.batch(ids[0], ids[3]), "")
	f.assertReservations(t, ids[0], ids[2], ids[3])
	for _, id := range []string{ids[0], ids[2], ids[3]} {
		single.VisitorConnectionID = id
		f.command(t, single, "")
	}
	f.assertReservations(t)
}

func TestPublicPeerCarrierReserveBatchBoundIsNotVisitorCapacity(t *testing.T) {
	ids := relayBatchVisitorIDs(tunnelv1.MaxServicePeerReserveBatchIDs + 1)
	f := newServicePeerBatchFixture(t, len(ids))
	f.command(t, f.batch(ids[:tunnelv1.MaxServicePeerReserveBatchIDs]...), "")
	f.command(t, f.batch(ids[tunnelv1.MaxServicePeerReserveBatchIDs:]...), "")
	f.assertReservations(t, ids...)
	f.command(t, f.batch(ids[:tunnelv1.MaxServicePeerReserveBatchIDs]...), "")
	f.assertReservations(t, ids...)
}

func TestPublicPeerCarrierReserveBatchesCannotPartiallyInterleave(t *testing.T) {
	f := newServicePeerBatchFixture(t, 3)
	ids := relayBatchVisitorIDs(5)
	f.command(t, f.batch(ids[0]), "")
	headers := []tunnelv1.ServiceForwardingHeader{f.batch(ids[0], ids[1], ids[2]), f.batch(ids[0], ids[3], ids[4])}
	incoming := make([]*tunnel.IncomingServiceForwardingStream, len(headers))
	streams := make([]*servicePeerCommandStream, len(headers))
	for i, h := range headers {
		incoming[i], streams[i] = decodeServicePeerCommand(t, f.servicePeerCleanupFixture, h)
	}
	start := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(start) })
	var workers []<-chan error
	for _, request := range incoming {
		workers = append(workers, relayWorker(t, unblock, func() error {
			<-start
			return f.acceptor.forwardPeerCarrier(t.Context(), request)
		}))
	}
	unblock()
	winner := -1
	for i, done := range workers {
		if err := relayAwait(t, done); err != nil {
			t.Fatal(err)
		}
		reply, err := tunnelv1.ReadReturnFrame(&streams[i].response)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case reply.Kind == tunnelv1.ReturnAccepted:
			if winner != -1 {
				t.Fatal("both competing batches exceeded process capacity")
			}
			winner = i
		case reply.Kind == tunnelv1.ReturnRejected && reply.Code == tunnelv1.CapacityExceeded:
		default:
			t.Fatal("unexpected batch response", reply)
		}
	}
	if winner == -1 {
		t.Fatal("neither complete batch acquired the available capacity")
	}
	f.assertReservations(t, headers[winner].Peer.VisitorConnectionIDs...)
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
	if err := f.acceptor.forwardPeerCarrier(t.Context(), incoming); err != nil {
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
