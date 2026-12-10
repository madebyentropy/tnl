package service

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestIngressPeerOptimizationCapacityKeepsOrdinaryForwarding(t *testing.T) {
	prepared, bound, _, _ := privateFixture(t, "127.0.0.1:1")
	bound.resources.IngressPeers = 1
	claimed, relay := newClaimedTestPair(t, bound, 0, nil)
	open := func(peer bool) (*tunnel.IncomingServiceForwardingStream, <-chan error) {
		t.Helper()
		header := privateHeader(t, claimed.ref)
		if peer {
			header.Peer = &tunnelv1.ServicePeerOffer{ServerName: prepared.managedHostname}
		}
		done := make(chan error, 1)
		go func() {
			connection, _, err := relay.OpenServiceForwardingDelivery(t.Context(), header)
			if connection != nil {
				_ = connection.Close()
			}
			done <- err
		}()
		incoming, err := claimed.session.AcceptDispatchedServiceForwardingStream(t.Context(), claimed.dispatcher)
		if err != nil {
			t.Fatal(err)
		}
		return incoming, done
	}
	first, firstDone := open(true)
	visitor, code := claimed.newForwardingVisitor(first)
	if visitor == nil || code != "" {
		t.Fatal("first peer was rejected", code)
	}
	if err := first.AcceptPeer(); err != nil {
		t.Fatal(err)
	}
	if err := claimedAwait(t, firstDone); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = visitor.Close() })
	excess, excessDone := open(true)
	if next, code := claimed.newForwardingVisitor(excess); next != nil || code != tunnelv1.InvalidMessage {
		t.Fatal("excess peer was not rejected for ordinary fallback", code)
	}
	_ = excess.Reject(tunnelv1.InvalidMessage)
	if err := claimedAwait(t, excessDone); err == nil {
		t.Fatal("excess peer was accepted")
	}
	ordinary, ordinaryDone := open(false)
	next, code := claimed.newForwardingVisitor(ordinary)
	if next == nil || next.peer != nil || code != "" {
		t.Fatal("peer capacity rejected ordinary forwarding", code)
	}
	_ = ordinary.Accept()
	if err := claimedAwait(t, ordinaryDone); err != nil {
		t.Fatal(err)
	}
	_ = next.Close()
	_ = visitor.Close()
	if bound.ingressPeers != 0 {
		t.Fatal("closed peer did not release its capacity")
	}
	reused, reusedDone := open(true)
	last, code := claimed.newForwardingVisitor(reused)
	if last == nil || code != "" {
		t.Fatal("joined peer capacity was not reusable", code)
	}
	_ = reused.AcceptPeer()
	if err := claimedAwait(t, reusedDone); err != nil {
		t.Fatal(err)
	}
	_ = last.Close()
}
