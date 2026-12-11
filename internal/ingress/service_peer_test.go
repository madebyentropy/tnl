package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestServicePeerExplicitUnsupportedFallsBackBeforeVisitorBytes(t *testing.T) {
	f := newAdmissionTransportFixture(t)
	f.header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
	configureFixtureSharedPeerForwarder(t, f.forwarder, &tls.Config{}, f.relay, f.header)
	f.assertOrdinaryTraffic(t, true, f.openPeerFallback)
}

func TestServicePeerMissingSharedStateUsesOrdinaryForwarding(t *testing.T) {
	f := newAdmissionTransportFixture(t)
	f.forwarder.peerTLS = &tls.Config{}
	f.header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
	f.assertOrdinaryTraffic(t, false, func(ctx context.Context, proxy, initial []byte) (net.Conn, error) {
		connection, err := f.forwarder.OpenService(ctx, f.relay, f.header, nil)
		if err == nil {
			_, err = connection.Write(append(proxy, initial...))
		}
		return connection, err
	})
}

func configureFixtureSharedPeerForwarder(t *testing.T, f *Forwarder, roots *tls.Config, relay ingressv1.ServiceRelay, header tunnelv1.ServiceForwardingHeader) {
	t.Helper()
	f.peerTLS = roots
	f.peerMode = pathselection.Auto
	f.peerLimit = 128
	f.peerVisitorCapacity = 4096
	ingress := *header.PublicService
	ingress.DestinationPort = 0
	authority, key, err := visitortoken.IssueVisitorSourceAuthority([32]byte{1}, tunnelv1.VisitorSourceAuthority{
		ServiceID: header.ServiceID, ServiceRunID: header.ServiceRunID, RunNumber: header.RunNumber,
		EndpointRevision: 1, IngressID: ingress.IngressID, IngressRunID: ingress.IngressRunID,
		IngressLeaseRevision: ingress.IngressLeaseRevision, VisitorPolicyRevision: 1, ValidUntil: header.ExpiresAt.Unix(),
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.peerState = func(context.Context, string, string) (ServicePeerState, error) {
		return ServicePeerState{ServiceID: header.ServiceID, RunID: header.ServiceRunID, RunNumber: header.RunNumber,
			Hostname: header.Peer.ServerName, Ingress: ingress, Authority: authority, Key: key,
			Until: header.ExpiresAt, Relays: []ingressv1.ServiceRelay{relay}}, nil
	}
}

func TestServicePeerCapacityAndBootstrapFailureNeverDowngrade(t *testing.T) {
	for _, stage := range []string{"capacity", "bootstrap", "invalid header", "ordinary acceptance"} {
		t.Run(stage, func(t *testing.T) {
			material := newForwardingTestMaterial(t)
			var attempts atomic.Int32
			completed := make(chan error, 1)
			server := startForwardingTestServer(t, material, func(ctx context.Context, transport muxsession.Session) (result error) {
				defer func() { completed <- result }()
				session, err := restorationAcceptIngress(ctx, transport)
				if err != nil {
					return err
				}
				defer session.Close()
				for {
					incoming, err := session.AcceptServiceForwardingStream(ctx)
					if err != nil {
						return nil
					}
					attempts.Add(1)
					if incoming.Header.Peer == nil || incoming.Header.Peer.Mode != tunnelv1.ServicePeerCarrier {
						return errors.New("shared peer failure downgraded to another engine")
					}
					if stage == "capacity" {
						if err := incoming.Reject(tunnelv1.CapacityExceeded); err != nil {
							return err
						}
						continue
					}
					if stage == "invalid header" {
						if err := incoming.Reject(tunnelv1.InvalidMessage); err != nil {
							return err
						}
						continue
					}
					if stage == "ordinary acceptance" {
						if err := incoming.Accept(); err != nil {
							return err
						}
						var first [1]byte
						n, err := incoming.Stream().Read(first[:])
						_ = incoming.Stream().Close()
						if n != 0 || err == nil {
							return errors.New("inconsistent capability received bootstrap bytes")
						}
						continue
					}
					if err := incoming.AcceptPeer(); err != nil {
						return err
					}
					var first [1]byte
					if _, err := io.ReadFull(incoming.Stream(), first[:]); err != nil {
						return err
					}
					_ = incoming.Stream().Close()
				}
			})
			forwarder := newTestForwarder(t, material)
			relay, header := restorationPoolTuple(t, server.address(), material.serverName)
			header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
			configureFixtureSharedPeerForwarder(t, forwarder, &tls.Config{RootCAs: material.roots}, relay, header)
			ingress := &Server{config: Config{SharedPeerDelivery: true, Forwarder: forwarder}, backends: make(map[net.Conn]struct{})}
			ctx := ingressContext(t)
			until, _ := ctx.Deadline()
			connection, err := ingress.openPrivateRelay(ctx, ctx, relay, header, nil, nil, until, nil)
			if connection != nil || err == nil || errors.Is(err, errSharedPeerUnsupported) {
				t.Fatal("shared peer failure allowed ordinary fallback", err)
			}
			if stage == "capacity" {
				var rejected *tunnel.ProtocolError
				if !errors.As(err, &rejected) || rejected.Code != tunnelv1.CapacityExceeded {
					t.Fatal("configured exhaustion lost its capacity result", err)
				}
			}
			_ = forwarder.Close()
			if err := ingressAwait(t, completed); err != nil || attempts.Load() != 1 {
				t.Fatal("shared failure retried through another engine", attempts.Load(), err)
			}
		})
	}
}

func TestServicePeerDistinctPeerLimitConfiguration(t *testing.T) {
	material := newForwardingTestMaterial(t)
	for _, limit := range []int{-1, 0, 9} {
		f, err := NewForwarder(ForwarderConfig{PeerLimit: limit, TLSConfig: &tls.Config{RootCAs: material.roots}, ClusterSecret: forwardingClusterSecret})
		if limit < 0 {
			if err == nil {
				_ = f.Close()
				t.Fatal("negative peer limit was accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		want := limit
		if want == 0 {
			want = 128
		}
		if f.peerLimit != want {
			t.Error("distinct peer limit changed", f.peerLimit, want)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
