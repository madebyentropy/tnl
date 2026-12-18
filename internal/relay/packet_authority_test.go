package relay

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerPacketGrantMatchesEstablishedCarrier(t *testing.T) {
	f := newServicePeerBatchFixture(t, 1)
	rc, registry := f.carrier, f.acceptor.registry
	original := f.acceptor.snapshot()
	current := original
	rc.grant.authority.snapshot = func() *LeaseSnapshot { return current }
	allowed := 0
	for mask := range 1 << 10 {
		h, lease := f.request.Header, original.Lease()
		if mask&1 != 0 {
			h.ExpiresAt = f.now
		}
		if mask&2 != 0 {
			h.ServingUntil = f.now
		}
		if mask&4 != 0 {
			lease.ServingUntil = f.now
		}
		lease.Draining = mask&8 != 0
		if mask&16 != 0 {
			lease.DrainDeadline = new(f.now.Add(time.Second))
			if mask&32 != 0 {
				lease.DrainDeadline = new(f.now)
			}
		}
		if mask&64 != 0 {
			lease.RelayRunId += "-restarted"
		}
		if mask&128 != 0 {
			lease.RelayLeaseRevision++
		}
		registry.draining.Store(mask&256 != 0)
		life, cancel := context.WithCancel(t.Context())
		if mask&512 != 0 {
			cancel()
		}
		rc.grant.life = life
		rc.grant.publish(h)
		current = original.renewed(lease)
		c, ok := registry.establishedCarrier(h, lease, f.now)
		want := ok && c == rc.connection && life.Err() == nil
		got := rc.permitsPackets()
		open := rc.permitsOpening()
		cancel()
		if got != want || open != (want && !lease.Draining && !registry.draining.Load()) {
			t.Fatalf("state %010b: opening=%t installed grant=%t established carrier=%t", mask, open, got, want)
		}
		if got {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatal("missing live drain and serving cases", allowed)
	}
}

func TestPublicPeerPacketGrantRechecksAfterClockRead(t *testing.T) {
	for _, change := range []string{"grant", "drain", "gap", "cancel", "remove", "replace", "supersede", "close", "renew"} {
		t.Run(change, func(t *testing.T) {
			f := newServicePeerBatchFixture(t, 1)
			rc, registry := f.carrier, f.acceptor.registry
			if !rc.permitsPackets() {
				t.Fatal("fixture did not open the circuit")
			}
			var lease atomic.Pointer[LeaseSnapshot]
			lease.Store(f.acceptor.snapshot())
			f.acceptor.snapshot = lease.Load
			rc.grant.authority.snapshot = lease.Load
			entered, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			wait := sync.OnceFunc(func() { close(entered); <-resume })
			rc.grant.now = func() time.Time { wait(); return f.now }
			result := make(chan bool, 1)
			go func() { result <- rc.permitsPackets() }()
			relayAwait(t, entered)
			h, next := f.request.Header, lease.Load().Lease()
			switch change {
			case "grant":
				h.ExpiresAt = f.now
				rc.grant.publish(h)
			case "drain":
				next.Draining = true
				next.DrainDeadline = new(f.now)
				lease.Store(lease.Load().renewed(next))
			case "gap":
				lease.Store(nil)
				lease.Store(NewLeaseSnapshot(next))
			case "cancel":
				f.cancel()
			case "remove", "replace", "supersede":
				if change == "supersede" {
					h.PublisherConnectionID = "pc_bbbbbbbbbbbbbbbbbbbbbb"
					h.ConnectionAssignmentRevision++
				} else if err := registry.remove(rc.connection); err != nil {
					t.Fatal(err)
				}
				if change != "remove" {
					other, _ := serviceConnectionFixture(t, h)
					if err := registry.insert(other); err != nil {
						t.Fatal(err)
					}
					if got, ok := registry.candidate(h, next, f.now); !ok || got != other {
						t.Fatal("replacement was not selectable")
					}
				}
			case "close":
				if err := registry.Close(); err != nil {
					t.Fatal(err)
				}
			case "renew":
				next.ServingUntil = next.ServingUntil.Add(time.Minute)
				lease.Store(lease.Load().renewed(next))
			}
			release()
			if got := relayAwait(t, result); got != (change == "renew") || rc.permitsPackets() != got {
				t.Fatal("stale packet decision", got)
			}
		})
	}
}

func TestPublicPeerPacketGrantFollowsOnlyLiveRenewals(t *testing.T) {
	f := newServicePeerBatchFixture(t, 1)
	rc := f.carrier
	h := f.request.Header
	offer := *h.Peer
	offer.Mode = tunnelv1.ServicePeerRenew
	offer.DeliveryKey = nil
	h.Peer = &offer
	old := h.ExpiresAt
	h.ExpiresAt = old.Add(time.Minute)
	h.ServingUntil = old.Add(30 * time.Second)
	next := f.lease
	next.ServingUntil = h.ExpiresAt
	current := f.acceptor.snapshot().renewed(next)
	f.acceptor.snapshot = func() *LeaseSnapshot { return current }
	rc.grant.authority.snapshot = f.acceptor.snapshot
	if code := rc.applyCommand(f.acceptor, h); code != "" {
		t.Fatal(code)
	}
	f.now = old
	if !rc.permitsPackets() {
		t.Fatal("renewed authority kept the opening deadline")
	}
	f.now = h.ServingUntil
	h.ServingUntil = h.ExpiresAt
	if _, valid := f.acceptor.registry.establishedCarrier(h, current.Lease(), f.now); !valid {
		t.Fatal("late renewal command did not have independent live authority")
	}
	if rc.permitsPackets() || rc.applyCommand(f.acceptor, h) != tunnelv1.StaleConnectionAssignment || rc.permitsPackets() {
		t.Fatal("late renewal revived an expired grant")
	}
}

func TestPublicPeerCommandRechecksAfterCandidateSelection(t *testing.T) {
	for _, change := range []string{"renew", "gap", "drain", "lease deadline", "command deadline", "carrier deadline"} {
		t.Run(change, func(t *testing.T) {
			f := newServicePeerBatchFixture(t, 1)
			h := f.batch(relayBatchVisitorIDs(1)...)
			h.Peer.DeliveryKey = nil
			current := f.acceptor.snapshot()
			cut := f.now.Add(time.Second)
			if change == "command deadline" {
				h.ExpiresAt = cut
			}
			if change == "carrier deadline" {
				f.carrier.header.ServingUntil = cut
				f.carrier.grant.publish(f.carrier.header)
			}
			if _, valid := f.acceptor.registry.candidate(h, current.Lease(), f.now); !valid {
				t.Fatal("command did not begin with live authority")
			}
			f.acceptor.snapshot = func() *LeaseSnapshot { return current }
			f.carrier.grant.authority.snapshot = f.acceptor.snapshot
			// the first clock sample belongs to the lookup. commit must
			// observe changes made while waiting for the registry.
			changeAuthority := sync.OnceFunc(func() {
				next := current.Lease()
				switch change {
				case "renew":
					next.ServingUntil = next.ServingUntil.Add(time.Minute)
					current = current.renewed(next)
				case "gap":
					current = NewLeaseSnapshot(next)
				case "drain":
					f.acceptor.registry.draining.Store(true)
				case "lease deadline":
					next.ServingUntil = cut
					current = current.renewed(next)
				}
				f.now = cut
			})
			f.acceptor.now = func() time.Time {
				now := f.now
				changeAuthority()
				return now
			}
			code := f.carrier.applyCommand(f.acceptor, h)
			if change == "renew" {
				if code != "" {
					t.Fatal("uninterrupted renewal interrupted admission", code)
				}
				f.assertReservations(t, h.Peer.VisitorConnectionIDs...)
			} else {
				if code != tunnelv1.StaleConnectionAssignment {
					t.Fatal("stale command admitted", code)
				}
				f.assertReservations(t)
			}
		})
	}
}

func TestConnectorPacketGrantDoesNotWaitForBridgeWatcher(t *testing.T) {
	for _, change := range []string{"drain", "deadline", "signer", "signer restored", "restart", "gap", "registry drain", "publisher drain", "renew"} {
		t.Run(change, func(t *testing.T) {
			f := newConnectorBindingFixture(t)
			var lease atomic.Pointer[LeaseSnapshot]
			lease.Store(f.acceptor.CurrentLease())
			f.acceptor.CurrentLease = lease.Load
			d, _ := f.candidate(t, 1, "192.0.2.1:12345")
			b := isolatedConnectorBridge(t, d, t.Context())
			packet := tunnelv1.PeerPacket{Kind: tunnelv1.PeerData}
			if !d.admit(packet) || !b.admit(packet) {
				t.Fatal("active registration denied data")
			}
			next := lease.Load().Lease()
			switch change {
			case "drain":
				next.Draining, next.DrainDeadline = true, new(time.Now().Add(time.Second))
			case "deadline":
				next.ServingUntil = time.Now()
			case "signer":
				*next.PeerSigningPublicKey = "another key"
			case "signer restored":
				other := lease.Load().Lease()
				*other.PeerSigningPublicKey = "another key"
				lease.Store(lease.Load().renewed(other))
			case "restart":
				next.RelayRunId += "-restarted"
			case "gap":
				lease.Store(nil)
			case "registry drain":
				f.acceptor.Publishers.draining.Store(true)
			case "publisher drain":
				if err := f.connection.paths.Drain(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "renew":
				next.ServingUntil = next.ServingUntil.Add(time.Minute)
			}
			lease.Store(lease.Load().renewed(next))
			for _, kind := range []tunnelv1.PeerPacketKind{tunnelv1.PeerData, tunnelv1.PeerProbe} {
				packet.Kind = kind
				want := change == "renew"
				if d.admit(packet) != want || b.admit(packet) != want {
					t.Fatal("connector and publisher did not follow the current lease", kind)
				}
			}
		})
	}
}

func TestRelayLeaseSnapshotCannotBeChangedThroughCopies(t *testing.T) {
	lease := relayv1.RelayLease{InternalNetworks: []string{"one"}, ObservedAddress: new("first"),
		PeerSigningPublicKey: new("original"), DrainDeadline: new(time.Now())}
	snapshot := NewLeaseSnapshot(lease)
	for _, copy := range []relayv1.RelayLease{lease, snapshot.Lease()} {
		copy.InternalNetworks[0], *copy.ObservedAddress, *copy.PeerSigningPublicKey = "two", "second", "changed"
		*copy.DrainDeadline = time.Time{}
	}
	if got := snapshot.Lease(); got.InternalNetworks[0] != "one" || *got.ObservedAddress != "first" ||
		*got.PeerSigningPublicKey != "original" || got.DrainDeadline.IsZero() {
		t.Fatal("published lease aliases a mutable copy")
	}
}
