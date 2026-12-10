package relay

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierReservationsAreExactBoundedAndIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, server := privateRelayPair(t, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version, Role: tunnelv1.Ingress, Credential: strings.Repeat("s", 32)})
	now := time.Now()
	h := tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerCarrierStream,
		ServiceID: privateRelayID("svc_"), ServiceRunID: privateRelayID("srun_"), RunNumber: 1,
		PublisherConnectionID: privateRelayID("pc_"), ConnectionAssignmentRevision: 1, ExpiresAt: now.Add(time.Minute),
		PublicService: &tunnelv1.PublicServiceAdmission{IngressID: "ingress-a", IngressRunID: privateRelayID("ir_"), IngressLeaseRevision: 1}},
		RelayServiceID: "relay-a", RelayID: "relay-process-a", RelayRunID: privateRelayID("rr_"), RelayLeaseRevision: 1, ServingUntil: now.Add(time.Minute)}
	h.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example", Mode: tunnelv1.ServicePeerCarrier, PeerID: privateRelayID(tunnelv1.IngressPeerPrefix), Revision: 1,
		Authority: &tunnelv1.VisitorSourceAuthority{ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: 1, EndpointRevision: 1,
			IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressLeaseRevision: 1,
			VisitorPolicyRevision: 1, ValidUntil: now.Add(time.Minute).Unix(), MAC: bytes.Repeat([]byte{1}, 32)}}
	lease := relayv1.RelayLease{RelayServiceId: h.RelayServiceID, RelayId: h.RelayID, RelayRunId: h.RelayRunID, RelayLeaseRevision: 1, ServingUntil: h.ServingUntil, ConnectionCapacity: 1}
	registry := NewServiceRegistry()
	connection := &serviceConnection{ref: tunnel.ServiceForwardingRef(h), lease: lease, paths: newStreamLifetime(server)}
	if err := registry.insert(connection); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	secrets, err := serverhttp.NewBearerSecrets(strings.Repeat("s", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	acceptor, err := NewForwardingAcceptor(ForwardingAcceptorConfig{ServiceRegistry: registry, CurrentLease: func() relayv1.RelayLease { return lease }, ClusterSecrets: secrets, StreamCapacity: 1, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	rc := &servicePeerCarrier{header: h, connection: connection, visitors: make(map[string]struct{}), changed: make(chan struct{}), revision: 1}
	key := servicePeerCarrierKey{server, h.Peer.PeerID, 0}
	acceptor.peers = map[servicePeerCarrierKey]*servicePeerCarrier{key: rc}
	command := func(header tunnelv1.ServiceForwardingHeader) tunnelv1.ErrorCode {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			incoming, err := server.AcceptServiceForwardingStream(ctx)
			if err == nil {
				defer incoming.Stream().Close()
				err = acceptor.peerCarrierCommand(ctx, servicePeerCarrierKey{incoming.OwnerSession(), header.Peer.PeerID, header.ConnectionSlot}, incoming)
			}
			done <- err
		}()
		stream, _, err := client.OpenServiceForwardingDelivery(ctx, header)
		if stream != nil {
			_ = stream.Close()
		}
		if serving := relayAwait(t, done); serving != nil {
			t.Fatal("sideband handler failed", serving)
		}
		if err == nil {
			return ""
		}
		var protocol *tunnel.ProtocolError
		if !errors.As(err, &protocol) {
			t.Fatal("invalid sideband error", err)
		}
		return protocol.Code
	}
	makeCommand := func(mode tunnelv1.ServicePeerMode, visitor string) tunnelv1.ServiceForwardingHeader {
		command := h
		offer := *h.Peer
		offer.Mode = mode
		command.Peer, command.VisitorConnectionID = &offer, visitor
		return command
	}
	first, second := privateRelayID("vc_"), "vc_bbbbbbbbbbbbbbbbbbbbbb"
	reserve := makeCommand(tunnelv1.ServicePeerReserve, first)
	for range 2 {
		if code := command(reserve); code != "" {
			t.Fatal("idempotent reserve failed", code)
		}
	}
	if len(acceptor.streams) != 1 || connection.peerReserved.Load() != 1 {
		t.Fatal("duplicate reserve charged twice")
	}
	if _, load := registry.Load(); load != 1 {
		t.Fatal("relay load omitted peer reservation", load)
	}
	if code := command(makeCommand(tunnelv1.ServicePeerReserve, second)); code != tunnelv1.CapacityExceeded {
		t.Fatal("reserve exceeded process capacity", code)
	}
	stale := reserve
	offer := *reserve.Peer
	offer.Revision++
	stale.Peer = &offer
	if code := command(stale); code != tunnelv1.StaleConnectionAssignment {
		t.Fatal("replacement inherited old carrier reservation", code)
	}
	for range 2 {
		if code := command(makeCommand(tunnelv1.ServicePeerRelease, first)); code != "" {
			t.Fatal("idempotent release failed", code)
		}
	}
	if len(acceptor.streams) != 0 || connection.peerReserved.Load() != 0 {
		t.Fatal("release did not return exactly its own capacity")
	}
	if code := command(makeCommand(tunnelv1.ServicePeerReserve, second)); code != "" {
		t.Fatal("joined capacity was not reusable", code)
	}
	if code := command(makeCommand(tunnelv1.ServicePeerRelease, second)); code != "" {
		t.Fatal(code)
	}
	now = h.ExpiresAt
	renew := makeCommand(tunnelv1.ServicePeerRenew, "")
	renew.ExpiresAt = now.Add(time.Minute)
	renew.ServingUntil = now.Add(time.Minute)
	lease.ServingUntil = renew.ServingUntil
	if code := command(renew); code != tunnelv1.StaleConnectionAssignment {
		t.Fatal("late renewal resurrected expired bridge", code)
	}
}
