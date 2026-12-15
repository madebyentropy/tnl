package daemon

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/transport/peer"
)

// the TCP frontend keeps a visitor source on one available ingress process.
// a plain control can outlive the peer idle timer, so wait after admission,
// before taking each phase's initial counters and releasing the visitor.
func waitReferenceIngress(t *testing.T) {
	t.Helper()
	if referenceLocalPaths() && !referenceAdaptive() {
		return
	}
	ready := func(name string) bool {
		r := separatedResource(t, name)
		if referenceAdaptive() {
			return r.DirectAvailable
		}
		return r.Direct
	}
	privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
		if ready("publishers") {
			for _, name := range separatedNames("ingresses") {
				if ready(name) {
					return true, nil
				}
			}
		}
		return false, nil
	})
}

func referenceIngressLossSocket(t *testing.T, ctx context.Context) (*peer.Socket, *referenceUDPSocket) {
	peers := make(map[netip.Addr]bool)
	for _, name := range separatedNames("ingresses") {
		addr, err := net.ResolveUDPAddr("udp4", name+":0")
		if err != nil {
			t.Fatal(err)
		}
		peers[addr.AddrPort().Addr().Unmap()] = true
	}
	physical, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := newReferenceUDPSocket(physical, peers)
	socket, err := peer.ListenSocketPacket(context.WithoutCancel(ctx), wire)
	if err != nil {
		t.Fatal(err)
	}
	return socket, wire
}

func measureIngressRecovery(t *testing.T, ctx context.Context, wire *referenceUDPSocket) {
	if !separatedRead(t, ctx, "udp.lose-direct", nil) {
		return
	}
	checks := referencePath.count(peer.ConnectivityChecking)
	before := referencePackets.snapshot()["udp"]
	wire.blocked.Store(true)
	separatedWrite(t, "udp.lost", time.Now())
	if !separatedRead(t, ctx, "udp.restore", nil) {
		return
	}
	privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
		return referencePath.relaying() && referencePath.count(peer.ConnectivityChecking) > checks, nil
	})
	fallback := referencePackets.snapshot()["udp"]
	wire.blocked.Store(false)
	restored := time.Now()
	waitReferenceIngress(t)
	recovered := referencePackets.snapshot()["udp"]
	separatedWrite(t, "udp.restored", restored)
	if !separatedRead(t, ctx, "udp.stop", nil) {
		return
	}
	after := referencePackets.snapshot()["udp"]
	separatedResult(t, "udp-continuity", map[string]uint64{
		"dropped_in": wire.droppedIn.Load(), "dropped_out": wire.droppedOut.Load(),
		"fallback_sends": fallback.Submitted - before.Submitted, "fallback_receives": fallback.Received - before.Received,
		"recovery_sends": after.Submitted - recovered.Submitted, "recovery_receives": after.Received - recovered.Received,
	})
}
