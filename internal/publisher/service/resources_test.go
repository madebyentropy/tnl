package service

import (
	"context"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/madebyentropy/tnl/internal/transport/tunnel"
)

func TestPublisherResourcesConcurrentPeerAdmissionAndJoinedReuse(t *testing.T) {
	b, original, _, _, _ := connectorPeerFixture(t, "127.0.0.1:1")
	b.resources.ConnectorPeers = 7
	binding := original.bindingSnapshot()
	var workers sync.WaitGroup
	start := make(chan struct{})
	accepted := make(chan *PeerSession, 30)
	for index := range 30 {
		workers.Go(func() {
			<-start
			next := binding
			next.pairID = fmt.Sprintf("cpp_%022d", index)
			if p, err := b.BindPeer(t.Context(), next); err == nil {
				accepted <- p
			}
		})
	}
	close(start)
	workers.Wait()
	close(accepted)
	if len(accepted) != 6 {
		t.Error("concurrent admission bypassed the configured live limit", len(accepted))
	}
	for p := range accepted {
		p.Close()
	}
	b.mu.Lock()
	live, current := b.livePeerCountLocked(), original.currentLocked()
	b.mu.Unlock()
	if live != 1 || !current {
		t.Fatal("excess admission or sibling cleanup interrupted existing work", live, current)
	}
	ctx, cancel := context.WithCancel(t.Context())
	next := binding
	next.pairID = "cpp_zzzzzzzzzzzzzzzzzzzzzz"
	replacement, err := b.BindPeer(ctx, next)
	if err != nil {
		cancel()
		t.Fatal("joined peers did not release capacity", err)
	}
	cancel()
	replacement.Close()
}

func TestPublisherResourcesSelection(t *testing.T) {
	env := map[string]string{
		"TNL_PUBLISHER_STREAMS":                 "16384",
		"TNL_PUBLISHER_INGRESS_PEERS":           "32",
		"TNL_PUBLISHER_CONNECTOR_PEERS":         "1024",
		"TNL_PUBLISHER_HTTP_PENDING":            "2048",
		"TNL_PUBLISHER_CONNECTOR_STREAMS":       "512",
		"TNL_PUBLISHER_CONNECTOR_RECEIVE_BYTES": "67108864",
	}
	lookup := func(key string) (string, bool) { value, ok := env[key]; return value, ok }
	resources, err := (ResourceLimits{HTTPPending: 3072}).Resolve(lookup)
	if err != nil {
		t.Fatal(err)
	}
	if resources.Streams != 16384 || resources.IngressPeers != 32 || resources.ConnectorPeers != 1024 || resources.HTTPPending != 3072 ||
		resources.Connector.Streams != 512 || resources.Connector.ReceiveBytes != 64<<20 {
		t.Fatal("explicit fields, process settings, and defaults were not resolved together", resources)
	}
	for _, value := range []string{"0", "-1", "1.5", "overflow", "1048577"} {
		env["TNL_PUBLISHER_STREAMS"] = value
		if _, err := (ResourceLimits{}).Resolve(lookup); err == nil {
			t.Fatal("accepted invalid stream capacity", value)
		}
	}
	if _, err := (ResourceLimits{Streams: 8192}).Resolve(lookup); err != nil {
		t.Fatal("explicit capacity did not override the environment", err)
	}
	if _, err := (ResourceLimits{Connector: tunnel.ConnectorResources{Streams: 4096, ReceiveBytes: 1024}}).Resolve(nil); err == nil {
		t.Fatal("accepted a connector count without enough control credit")
	}
}

func TestPublisherResourcesRelayCapacityIncludesBothPeerOwners(t *testing.T) {
	limits := ResourceLimits{Streams: 4096, HTTPPending: 1024, HTTPPendingRelay: 512, ConnectorPeers: 256, IngressPeers: 64}
	capacity, err := limits.RelayStreamCapacity()
	if err != nil || capacity != 4096+512+256+3*64+2 {
		t.Fatal("relay capacity omitted independent peer carriers or ingress repair overlap", capacity, err)
	}
	limits.IngressPeers = int(^uint(0) >> 1)
	if _, err := limits.RelayStreamCapacity(); err == nil {
		t.Fatal("ingress peer carriers overflowed relay stream capacity")
	}
}

func TestPublisherResourcesRelayCapacityChecksReplacementAddition(t *testing.T) {
	maximum := min(uint64(^uint(0)>>1), uint64(math.MaxUint32))
	// five streams cover the smallest visitor, HTTP setup, connector, and control
	// allowances. assign any remainder after full ingress triples to visitors.
	limits := ResourceLimits{Streams: 1 + int((maximum-5)%3), HTTPPending: 1, HTTPPendingRelay: 1, ConnectorPeers: 1, IngressPeers: int((maximum - 5) / 3)}
	capacity, err := limits.RelayStreamCapacity()
	if err != nil || uint64(capacity) != maximum {
		t.Fatal("exact transport boundary rejected", capacity, err)
	}
	// the live-carrier addition fits; only the replacement addition overflows.
	limits.IngressPeers++
	if _, err := limits.RelayStreamCapacity(); err == nil {
		t.Fatal("replacement allowance overflowed the transport range")
	}
}
