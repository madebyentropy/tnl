package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// the relay fixture admits carrier and reservation frames, then carries actual
// publisher TLS. ingress and publisher use their real peer and visitor owners.
func publicPeerBudgetRelay(t *testing.T, ctx context.Context, f *sourceForwardingFixture) (ingressv1.ServiceRelay, *tls.Config, *atomic.Int32) {
	t.Helper()
	serverTLS, roots := privateTransportTLS(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	life, cancel := context.WithCancel(ctx)
	var work sync.WaitGroup
	ordinary := new(atomic.Int32)
	work.Go(func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			work.Go(func() {
				defer raw.Close()
				transport, err := muxsession.AcceptWebSocket(life, raw, serverTLS, muxsession.WebSocketConfig{})
				if err != nil {
					return
				}
				defer transport.Close()
				session, _, err := tunnel.Accept(life, transport, func(_ context.Context, hello tunnelv1.Message) error {
					if hello.Role != tunnelv1.Ingress || hello.Credential != "budget-test" {
						return &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}
					}
					return nil
				})
				if err != nil {
					return
				}
				packets, err := peer.NewDispatchedSharedSession(life, transport)
				if err != nil {
					t.Error(err)
					return
				}
				defer packets.Close()
				for {
					incoming, err := session.AcceptIngressForwardingStream(life, packets)
					if err != nil {
						return
					}
					if incoming.Header.Peer == nil {
						ordinary.Add(1)
						_ = incoming.Reject(tunnelv1.InvalidMessage)
						continue
					}
					if incoming.Header.Peer.Mode != tunnelv1.ServicePeerCarrier {
						_ = incoming.Accept()
						_ = incoming.Stream().Close()
						continue
					}
					if err := incoming.AcceptPeer(); err != nil {
						_ = incoming.Stream().Close()
						continue
					}
					work.Go(func() {
						setup, finish := context.WithTimeout(life, 5*time.Second)
						defer finish()
						if err := f.bound.acceptPublicCarrier(setup, incoming.Header, incoming.Stream(), &Claimed{packets: packets}); err != nil {
							_ = incoming.Stream().Close()
						}
					})
				}
			})
		}
	})
	t.Cleanup(func() { cancel(); _ = listener.Close(); work.Wait() })
	h := f.header
	return ingressv1.ServiceRelay{
		ConnectionSlot: int(h.ConnectionSlot), ConnectionAssignmentRevision: int64(h.ConnectionAssignmentRevision),
		PublisherConnectionId: h.PublisherConnectionID, RelayServiceId: h.RelayServiceID,
		RelayId: h.RelayID, RelayRunId: h.RelayRunID, RelayLeaseRevision: int64(h.RelayLeaseRevision),
		InternalRelayAddress: listener.Addr().String(), TlsServerName: "relay.test", ServingUntil: h.ServingUntil,
	}, roots, ordinary
}

func TestPublicPeerResourcesCapacityReachesIngressOverVerifiedTLS(t *testing.T) {
	f := newSourceForwardingFixture(t)
	f.bound.resources.IngressPeers = 2
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	relay, relayTrust, ordinary := publicPeerBudgetRelay(t, ctx, f)
	open := func(variant string) (net.Conn, error) {
		t.Helper()
		h := f.header
		admission := *h.PublicService
		var err error
		admission.IngressRunID, err = opaqueid.New(opaqueid.IngressRunPrefix)
		if err != nil {
			t.Fatal(err)
		}
		h.PublicService = &admission
		h.VisitorConnectionID, err = opaqueid.New(opaqueid.VisitorConnectionPrefix)
		if err != nil {
			t.Fatal(err)
		}
		h.Peer = &tunnelv1.ServicePeerOffer{ServerName: f.prepared.managedHostname}
		identity := admission
		identity.DestinationPort = 0
		view, _, _ := f.prepared.policy.Current()
		now := view.AuthorityTime(time.Now())
		authority, key, err := visitortoken.IssueVisitorSourceAuthority(f.prepared.sourceKey, tunnelv1.VisitorSourceAuthority{
			ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: h.RunNumber, EndpointRevision: 1,
			IngressID: identity.IngressID, IngressRunID: identity.IngressRunID, IngressLeaseRevision: identity.IngressLeaseRevision,
			VisitorPolicyRevision: view.VisitorPolicyRevision, ValidUntil: now.Add(time.Minute).Unix(),
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		state := ingress.ServicePeerState{ServiceID: h.ServiceID, RunID: h.ServiceRunID, RunNumber: h.RunNumber,
			Hostname: h.Peer.ServerName, Ingress: identity, Authority: authority, Key: key, Until: h.ExpiresAt,
			Relays: []ingressv1.ServiceRelay{relay}}
		publisherTrust := f.verification.Clone()
		switch variant {
		case "invalid proof":
			state.Key[0] ^= 1
		case "stale assignment":
			state.Relays[0].ConnectionAssignmentRevision++
		case "untrusted publisher":
			publisherTrust.RootCAs = x509.NewCertPool()
		}
		forwarder, err := ingress.NewForwarder(ingress.ForwarderConfig{
			Context: ctx, TLSConfig: relayTrust, PublisherTLS: publisherTrust, ClusterSecret: "budget-test",
			QUIC: muxsession.DisabledConnector{}, TransportConfig: muxsession.WebSocketConfig{DisableProxy: true},
			PeerVisitorCapacity: 32, PeerConnectivity: peer.ConnectivityOptions{DisableDirect: true},
			PeerState: func(context.Context, string, string) (ingress.ServicePeerState, error) { return state, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := forwarder.Close(); err != nil {
				t.Error("close ingress budget fixture", err)
			}
		})
		connection, err := forwarder.OpenService(ctx, relay, h, func(context.Context) error { return nil })
		if err != nil {
			return connection, err
		}
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := connection.Write(publicSourceMetadata(t, f.prepared, h)); err != nil {
			_ = connection.Close()
			t.Fatal(err)
		}
		secure := tls.Client(connection, f.verification)
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = connection.Close()
			t.Fatal("verified visitor TLS", err)
		}
		t.Cleanup(func() { _ = connection.Close() })
		return secure, nil
	}
	request := func(connection net.Conn) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, "https://"+f.prepared.managedHostname+"/", strings.NewReader("one delivery"))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer application-secret")
		if err := request.Write(connection); err != nil {
			t.Fatal("existing peer stopped carrying requests", err)
		}
		response, err := http.ReadResponse(bufio.NewReader(connection), request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatal("existing peer changed response", response.Status)
		}
	}
	first, err := open("authorized")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := open("authorized")
	if err != nil {
		t.Fatal(err)
	}
	request(first)
	request(sibling)
	for _, variant := range []string{"authorized", "invalid proof", "stale assignment", "untrusted publisher"} {
		connection, err := open(variant)
		if connection != nil || err == nil {
			t.Fatal("excess ingress peer opened a visitor", variant, err)
		}
		var rejected *tunnel.ProtocolError
		capacity := errors.As(err, &rejected) && rejected.Code == tunnelv1.CapacityExceeded
		if capacity != (variant == "authorized") {
			t.Fatal("capacity classification was lost or disclosed without authentication", variant, err)
		}
	}
	request(first)
	request(sibling)
	f.bound.mu.Lock()
	count := len(f.bound.publicPeers)
	f.bound.mu.Unlock()
	if count != 2 || ordinary.Load() != 0 || f.delivered.Load() != 4 {
		t.Fatal("rejection replaced a peer, fell back, or changed delivery", count, ordinary.Load(), f.delivered.Load())
	}
}
