package relay

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierLoadCountsOnlyVisitorCapacity(t *testing.T) {
	f := newServicePeerCleanupFixture(t)
	f.acceptor.streams = make(chan struct{}, 2)
	done := f.start(t)
	relayAwait(t, f.incoming.readStarted)
	relayAwait(t, f.publisher.readStarted)
	if _, streams := f.acceptor.registry.Load(); streams != 0 {
		t.Error("idle carrier consumed reported visitor capacity", streams)
	}
	h := f.request.Header
	offer := *h.Peer
	offer.Mode = tunnelv1.ServicePeerReserve
	h.Peer, h.VisitorConnectionID = &offer, privateRelayID("vc_")
	incoming, stream := decodeServicePeerCommand(t, f, h)
	if err := f.acceptor.forwardPeerCarrier(t.Context(), incoming, f.packets); err != nil {
		t.Fatal(err)
	}
	assertServicePeerCommandReply(t, stream, "")
	if _, reported := f.acceptor.registry.Load(); reported != 1 || len(f.acceptor.streams) != 1 {
		t.Error("reported visitor load differs from charged capacity", reported, len(f.acceptor.streams))
	}
	f.cancel()
	if err := relayAwait(t, done); err != nil {
		t.Fatal(err)
	}
	if _, streams := f.acceptor.registry.Load(); streams != 0 {
		t.Error("joined carrier retained visitor load", streams)
	}
}

func TestPublicPeerEstablishedCarrierSurvivesDrainGrace(t *testing.T) {
	for _, drainingLease := range []bool{false, true} {
		name := "registry"
		if drainingLease {
			name = "lease"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newServicePeerCleanupFixture(t)
				var current atomic.Pointer[relayv1.RelayLease]
				current.Store(new(f.acceptor.currentLease()))
				f.acceptor.currentLease = func() relayv1.RelayLease { return *current.Load() }
				done := f.start(t)
				relayAwait(t, f.incoming.readStarted)
				relayAwait(t, f.publisher.readStarted)
				h := f.request.Header
				offer := *h.Peer
				offer.Mode = tunnelv1.ServicePeerReserve
				h.Peer, h.VisitorConnectionID = &offer, privateRelayID("vc_")
				incoming, response := decodeServicePeerCommand(t, f, h)
				if err := f.acceptor.forwardPeerCarrier(t.Context(), incoming, f.packets); err != nil {
					t.Fatal(err)
				}
				assertServicePeerCommandReply(t, response, "")
				if drainingLease {
					lease := f.acceptor.currentLease()
					lease.Draining = true
					lease.DrainDeadline = new(time.Now().Add(30 * time.Second))
					current.Store(&lease)
				}
				drain, stop := context.WithTimeout(t.Context(), 30*time.Second)
				defer stop()
				drained := make(chan error, 1)
				go func() { drained <- f.acceptor.registry.Drain(drain) }()
				time.Sleep(2 * time.Second)
				select {
				case err := <-done:
					t.Fatal("established carrier retired before the drain deadline", err)
				default:
				}
				if _, valid := f.acceptor.registry.candidate(h, f.acceptor.currentLease(), time.Now()); valid {
					t.Fatal("drain permitted new admission")
				}
				if _, valid := f.acceptor.registry.establishedCarrier(f.request.Header, f.acceptor.currentLease(), time.Now()); !valid {
					t.Fatal("drain invalidated established authority")
				}
				// new reservations fail, but the existing visitor can return its
				// exact charge without retiring the carrier during the grace.
				for _, command := range []struct {
					mode tunnelv1.ServicePeerMode
					code tunnelv1.ErrorCode
				}{
					{tunnelv1.ServicePeerReserve, tunnelv1.StaleConnectionAssignment},
					{tunnelv1.ServicePeerRelease, ""},
				} {
					offer.Mode = command.mode
					incoming, response := decodeServicePeerCommand(t, f, h)
					if err := f.acceptor.forwardPeerCarrier(t.Context(), incoming, f.packets); err != nil {
						t.Fatal(err)
					}
					assertServicePeerCommandReply(t, response, command.code)
				}
				if _, streams := f.acceptor.registry.Load(); streams != 0 {
					t.Fatal("draining visitor could not release its charge", streams)
				}
				if drainingLease {
					lease := f.acceptor.currentLease()
					lease.DrainDeadline = new(time.Now())
					current.Store(&lease)
					if _, valid := f.acceptor.registry.establishedCarrier(f.request.Header, lease, time.Now()); valid {
						t.Fatal("drain deadline permitted established delivery")
					}
				}
				// physical drain remains bounded; visitors cannot retain the
				// carrier indefinitely merely because it was already admitted.
				stop()
				relayAwait(t, drained)
				relayAwait(t, done)
			})
		})
	}
}
