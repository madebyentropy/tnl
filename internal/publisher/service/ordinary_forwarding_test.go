package service

import (
	"context"
	"errors"
	"testing"

	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestIngressPeerObsoleteVisitorOfferKeepsOrdinaryForwarding(t *testing.T) {
	prepared, bound, _, _ := privateFixture(t, "127.0.0.1:1")
	claimed, relay := newClaimedTestPair(t, bound, 0, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- claimed.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := claimedAwait(t, done); err != nil {
			t.Error("ordinary forwarding owner cleanup", err)
		}
	})
	header := privateHeader(t, claimed.ref)
	header.Peer = &tunnelv1.ServicePeerOffer{ServerName: prepared.managedHostname}
	connection, acceptedPeer, err := relay.OpenServiceForwardingDelivery(t.Context(), header)
	var rejected *tunnel.ProtocolError
	if connection != nil || acceptedPeer || !errors.As(err, &rejected) || rejected.Code != tunnelv1.InvalidMessage {
		t.Fatal("obsolete peer offer entered bootstrap or visitor delivery", acceptedPeer, err)
	}
	header.Peer = nil
	connection, acceptedPeer, err = relay.OpenServiceForwardingDelivery(t.Context(), header)
	if err != nil || acceptedPeer || connection == nil {
		t.Fatal("ordinary fallback was rejected", acceptedPeer, err)
	}
	_ = connection.Close()
}
