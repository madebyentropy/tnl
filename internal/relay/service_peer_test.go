package relay

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	serverhttp "github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	relayv1 "github.com/madebyentropy/tnl/pkg/api/control/private/relay/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublicPeerCarrierReservationsAreExactBoundedAndIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	metrics := observability.New("relay")
	defer metrics.Shutdown(t.Context())
	client, server := privateRelayPair(t, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version, Role: tunnelv1.Ingress, Credential: strings.Repeat("s", 32)})
	now := time.Now()
	h := servicePeerTestHeader(now)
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
	acceptor, err := NewForwardingAcceptor(ForwardingAcceptorConfig{ServiceRegistry: registry, CurrentLease: fixedLease(lease), ClusterSecrets: secrets, StreamCapacity: 1, Now: func() time.Time { return now }, Observer: metrics})
	if err != nil {
		t.Fatal(err)
	}
	rc := newServicePeerCarrier(ctx, cancel, h, connection.packetAuthority(acceptor.snapshot, acceptor.snapshot()), acceptor.now)
	key := servicePeerCarrierKey{server, h.Peer.PeerID, 0}
	acceptor.peers = map[servicePeerCarrierKey]*servicePeerCarrier{key: rc}
	command := func(header tunnelv1.ServiceForwardingHeader) tunnelv1.ErrorCode {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			incoming, err := server.AcceptServiceForwardingStream(ctx)
			if err == nil {
				err = acceptor.forwardPeerCarrier(incoming.Context(), incoming, nil)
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
	next := acceptor.snapshot().renewed(lease)
	acceptor.snapshot = func() *LeaseSnapshot { return next }
	rc.grant.authority.snapshot = acceptor.snapshot
	if code := command(renew); code != tunnelv1.StaleConnectionAssignment {
		t.Fatal("late renewal resurrected expired bridge", code)
	}
	assertRelayOperation(t, metrics, "RelayReservePeerVisitors", "success", 3)
	assertRelayOperation(t, metrics, "RelayPeerCommand", "success", 3)
	assertRelayOperation(t, metrics, "RelayOpenVisitorStream", "success", 0)
}

func TestPublicPeerCarrierLateReserveAfterRetirementDoesNotRecharge(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "removed"
		if replaced {
			name = "new revision"
		}
		t.Run(name, func(t *testing.T) {
			f := newServicePeerCleanupFixture(t)
			h := f.request.Header
			siblingHeader := h
			siblingHeader.ConnectionSlot = 1
			siblingHeader.PublisherConnectionID = "pc_bbbbbbbbbbbbbbbbbbbbbb"
			sibling := newServicePeerCleanupFixtureWithHeader(t, siblingHeader)
			siblingConnection, ok := sibling.acceptor.registry.candidate(siblingHeader, sibling.acceptor.currentLease(), time.Now())
			if !ok {
				t.Fatal("sibling fixture has no current publisher")
			}
			if err := f.acceptor.registry.insert(siblingConnection); err != nil {
				t.Fatal(err)
			}
			f.acceptor.streams = make(chan struct{}, 3)
			sibling.acceptor = f.acceptor
			done, siblingDone := f.start(t), sibling.start(t)
			for _, fixture := range []*servicePeerCleanupFixture{f, sibling} {
				relayAwait(t, fixture.incoming.readStarted)
				relayAwait(t, fixture.publisher.readStarted)
			}
			carrier := func(fixture *servicePeerCleanupFixture) *servicePeerCarrier {
				t.Helper()
				header := fixture.request.Header
				key := servicePeerCarrierKey{fixture.request.OwnerSession(), header.Peer.PeerID, header.ConnectionSlot}
				f.acceptor.peerMu.Lock()
				rc := f.acceptor.peers[key]
				f.acceptor.peerMu.Unlock()
				if rc == nil {
					t.Fatal("carrier was not installed")
				}
				return rc
			}
			retired, survivor := carrier(f), carrier(sibling)
			command := func(fixture *servicePeerCleanupFixture, mode tunnelv1.ServicePeerMode, visitor string) (*tunnel.IncomingServiceForwardingStream, *servicePeerCommandStream) {
				t.Helper()
				header := fixture.request.Header
				offer := *header.Peer
				offer.Mode = mode
				header.Peer, header.VisitorConnectionID = &offer, visitor
				return decodeServicePeerCommand(t, fixture, header)
			}
			serve := func(incoming *tunnel.IncomingServiceForwardingStream, stream *servicePeerCommandStream, want tunnelv1.ErrorCode) {
				t.Helper()
				if err := f.acceptor.forwardPeerCarrier(t.Context(), incoming, f.packets); err != nil {
					t.Fatal(err)
				}
				assertServicePeerCommandReply(t, stream, want)
			}
			existing, late := privateRelayID("vc_"), "vc_bbbbbbbbbbbbbbbbbbbbbb"
			for _, fixture := range []*servicePeerCleanupFixture{f, sibling} {
				incoming, stream := command(fixture, tunnelv1.ServicePeerReserve, existing)
				serve(incoming, stream, "")
			}
			if len(f.acceptor.streams) != 2 {
				t.Fatal("both carriers did not reserve the existing visitor")
			}
			delayed, response := command(f, tunnelv1.ServicePeerReserve, late)
			gate := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(gate) })
			lateDone := relayWorker(t, unblock, func() error {
				// decoding has finished, but the relay has not applied the command.
				<-gate
				return f.acceptor.forwardPeerCarrier(t.Context(), delayed, f.packets)
			})
			// release can overtake the delayed reserve. retiring its exact carrier
			// must prevent that old command from charging capacity afterward.
			incoming, stream := command(f, tunnelv1.ServicePeerRelease, late)
			serve(incoming, stream, "")
			retired.cancel()
			if err := relayAwait(t, done); err != nil {
				t.Fatal("carrier retirement failed", err)
			}
			if retired.connection.peerReserved.Load() != 0 || survivor.connection.peerReserved.Load() != 1 || len(f.acceptor.streams) != 1 {
				t.Fatal("retirement did not return only its own reservations")
			}
			want := tunnelv1.Unavailable
			if replaced {
				next := h
				offer := *h.Peer
				offer.Revision++
				next.Peer = &offer
				request, nextStream := decodeServicePeerCommand(t, f, next)
				var accepted bytes.Buffer
				if err := tunnelv1.WriteReturnFrame(&accepted, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
					t.Fatal(err)
				}
				if err := tunnelv1.WriteReturnFrame(&accepted, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
					t.Fatal(err)
				}
				publisher := newServicePeerFaultStream(accepted.Bytes())
				f.publisherTransport.outgoing = publisher
				replacementDone := relayWorker(t, f.cancel, func() error { return f.acceptor.forwardPeerCarrier(f.ctx, request, f.packets) })
				relayAwait(t, nextStream.readStarted)
				relayAwait(t, publisher.readStarted)
				replacement := carrier(f)
				if replacement == retired || replacement.revision != offer.Revision {
					t.Fatal("replacement did not own a new carrier revision")
				}
				t.Cleanup(func() { replacement.cancel(); relayAwait(t, replacementDone) })
				want = tunnelv1.StaleConnectionAssignment
			}
			unblock()
			if err := relayAwait(t, lateDone); err != nil {
				t.Fatal(err)
			}
			assertServicePeerCommandReply(t, response, want)
			if retired.connection.peerReserved.Load() != 0 || survivor.connection.peerReserved.Load() != 1 || len(f.acceptor.streams) != 1 {
				t.Fatal("late reserve recharged capacity or changed its sibling")
			}
			select {
			case err := <-siblingDone:
				t.Fatal("retiring one carrier stopped its sibling", err)
			default:
			}
			incoming, stream = command(sibling, tunnelv1.ServicePeerRelease, existing)
			serve(incoming, stream, "")
			if survivor.connection.peerReserved.Load() != 0 || len(f.acceptor.streams) != 0 {
				t.Fatal("surviving carrier could not return its own reservation")
			}
			survivor.cancel()
			if err := relayAwait(t, siblingDone); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type servicePeerCommandStream struct {
	*servicePeerFaultStream
	response bytes.Buffer
}

func (s *servicePeerCommandStream) Write(p []byte) (int, error) { return s.response.Write(p) }

func decodeServicePeerCommand(t *testing.T, fixture *servicePeerCleanupFixture, header tunnelv1.ServiceForwardingHeader) (*tunnel.IncomingServiceForwardingStream, *servicePeerCommandStream) {
	t.Helper()
	if header.Peer.Mode != tunnelv1.ServicePeerCarrier {
		offer := *header.Peer
		offer.DeliveryKey = nil
		header.Peer = &offer
	}
	var opening bytes.Buffer
	if _, err := tunnelv1.WriteServiceOpening(&opening, header); err != nil {
		t.Fatal(err)
	}
	stream := &servicePeerCommandStream{servicePeerFaultStream: newServicePeerFaultStream(opening.Bytes())}
	fixture.ingressTransport.incoming <- stream
	incoming, err := fixture.request.OwnerSession().AcceptServiceForwardingStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return incoming, stream
}

func assertServicePeerCommandReply(t *testing.T, stream *servicePeerCommandStream, want tunnelv1.ErrorCode) {
	t.Helper()
	reply, err := tunnelv1.ReadReturnFrame(&stream.response)
	kind := tunnelv1.ReturnAccepted
	if want != "" {
		kind = tunnelv1.ReturnRejected
	}
	if err != nil || reply.Kind != kind || reply.Code != want {
		t.Fatalf("sideband reply = %+v, %v; want %v/%s", reply, err, kind, want)
	}
}

func servicePeerTestHeader(now time.Time) tunnelv1.ServiceForwardingHeader {
	h := tunnelv1.ServiceForwardingHeader{ServiceStreamHeader: tunnelv1.ServiceStreamHeader{ProtocolVersion: tunnelv1.Version, Kind: tunnelv1.ServicePeerCarrierStream,
		ServiceID: privateRelayID("svc_"), ServiceRunID: privateRelayID("srun_"), RunNumber: 1,
		PublisherConnectionID: privateRelayID("pc_"), ConnectionAssignmentRevision: 1, ExpiresAt: now.Add(time.Minute),
		PublicService: &tunnelv1.PublicServiceAdmission{IngressID: "ingress-a", IngressRunID: privateRelayID("ir_"), IngressLeaseRevision: 1}},
		RelayServiceID: "relay-a", RelayID: "relay-process-a", RelayRunID: privateRelayID("rr_"), RelayLeaseRevision: 1, ServingUntil: now.Add(time.Minute)}
	h.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example", Mode: tunnelv1.ServicePeerCarrier, PeerID: privateRelayID(tunnelv1.IngressPeerPrefix), Revision: 1,
		Authority: &tunnelv1.VisitorSourceAuthority{ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: 1, EndpointRevision: 1,
			IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressLeaseRevision: 1,
			VisitorPolicyRevision: 1, ValidUntil: now.Add(time.Minute).Unix(), MAC: bytes.Repeat([]byte{1}, 32)}}
	return h
}
