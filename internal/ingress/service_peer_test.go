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
	servicePeerCompatibility(t)
}

func servicePeerCompatibility(t *testing.T) {
	t.Helper()
	material := newForwardingTestMaterial(t)
	var visitor string
	completed := make(chan error, 1)
	server := startForwardingTestServer(t, material, func(ctx context.Context, transport muxsession.Session) (result error) {
		defer func() { completed <- result }()
		session, err := restorationAcceptIngress(ctx, transport)
		if err != nil {
			return err
		}
		defer session.Close()
		for attempt := range 2 {
			incoming, err := session.AcceptServiceForwardingStream(ctx)
			if err != nil {
				return err
			}
			if attempt == 0 {
				if incoming.Header.Peer == nil || incoming.Header.Peer.Mode != tunnelv1.ServicePeerCarrier || incoming.Header.VisitorConnectionID != "" {
					return errors.New("missing shared carrier offer or borrowed visitor identity")
				}
				if err := incoming.Reject(tunnelv1.ServicePeerUnsupported); err != nil {
					return err
				}
				continue
			}
			defer incoming.Stream().Close()
			if incoming.Header.Peer != nil || incoming.Header.VisitorConnectionID != visitor {
				return errors.New("fallback changed visitor admission")
			}
			if err := incoming.Accept(); err != nil {
				return err
			}
			var payload [4]byte
			if _, err := io.ReadFull(incoming.Stream(), payload[:]); err != nil || string(payload[:]) != "ping" {
				return errors.Join(err, errors.New("ordinary visitor data changed"))
			}
			_, err = incoming.Stream().Write([]byte("pong"))
			if err != nil {
				return err
			}
			if err := incoming.CloseWrite(ctx); err != nil {
				return err
			}
			_, err = io.Copy(io.Discard, incoming.Stream())
			return err
		}
		return nil
	})
	forwarder := newTestForwarder(t, material)
	relay, header := restorationPoolTuple(t, server.address(), material.serverName)
	header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
	visitor = header.VisitorConnectionID
	configureFixtureSharedPeerForwarder(t, forwarder, &tls.Config{RootCAs: material.roots}, relay, header)
	ingress := &Server{config: Config{SharedPeerDelivery: true, Forwarder: forwarder}, backends: make(map[net.Conn]struct{})}
	ctx := ingressContext(t)
	until, _ := ctx.Deadline()
	connection, err := ingress.openPrivateRelay(ctx, ctx, relay, header, nil, nil, until, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := io.WriteString(connection, "ping"); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil || string(reply[:]) != "pong" {
		t.Fatalf("legacy fallback: %q %v", reply, err)
	}
	if err := connection.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := ingressAwait(t, completed); err != nil {
		t.Fatal(err)
	}
}

func TestServicePeerMissingSharedStateUsesOrdinaryForwarding(t *testing.T) {
	material := newForwardingTestMaterial(t)
	completed := make(chan error, 1)
	server := startForwardingTestServer(t, material, func(ctx context.Context, transport muxsession.Session) (result error) {
		defer func() { completed <- result }()
		session, err := restorationAcceptIngress(ctx, transport)
		if err != nil {
			return err
		}
		defer session.Close()
		incoming, err := session.AcceptServiceForwardingStream(ctx)
		if err != nil {
			return err
		}
		if incoming.Header.Peer != nil {
			return errors.New("missing shared state offered a peer")
		}
		if err := incoming.Accept(); err != nil {
			return err
		}
		var payload [4]byte
		if _, err := io.ReadFull(incoming.Stream(), payload[:]); err != nil || string(payload[:]) != "ping" {
			return errors.Join(err, errors.New("ordinary forwarding failed"))
		}
		return nil
	})
	forwarder := newTestForwarder(t, material)
	forwarder.peerTLS = &tls.Config{RootCAs: material.roots}
	relay, header := restorationPoolTuple(t, server.address(), material.serverName)
	header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
	connection, err := forwarder.OpenService(ingressContext(t), relay, header, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := io.WriteString(connection, "ping"); err != nil {
		t.Fatal(err)
	}
	if err := ingressAwait(t, completed); err != nil {
		t.Fatal(err)
	}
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
