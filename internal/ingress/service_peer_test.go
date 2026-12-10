package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestServicePeerOrdinaryAcceptanceFallsBackBeforeVisitorBytes(t *testing.T) {
	servicePeerCompatibility(t, false)
}

func TestServicePeerOldDecoderRejectionFallsBackBeforeVisitorBytes(t *testing.T) {
	servicePeerCompatibility(t, true)
}

func servicePeerCompatibility(t *testing.T, reject bool) {
	t.Helper()
	material := newForwardingTestMaterial(t)
	completed := make(chan error, 1)
	server := startForwardingTestServer(t, material, func(ctx context.Context, transport muxsession.Session) (result error) {
		defer func() { completed <- result }()
		session, err := restorationAcceptIngress(ctx, transport)
		if err != nil {
			return err
		}
		defer session.Close()
		var visitor string
		for attempt := range 2 {
			incoming, err := session.AcceptServiceForwardingStream(ctx)
			if err != nil {
				return err
			}
			if attempt == 0 {
				if incoming.Header.Peer == nil {
					return errors.New("missing peer offer")
				}
				visitor = incoming.Header.VisitorConnectionID
				if reject {
					if err := incoming.Reject(tunnelv1.InvalidMessage); err != nil {
						return err
					}
					continue
				}
				if err := incoming.Accept(); err != nil {
					return err
				}
				var first [1]byte
				n, err := incoming.Stream().Read(first[:])
				_ = incoming.Stream().Close()
				if n != 0 || err == nil {
					return errors.New("unsupported publisher received bootstrap or visitor bytes")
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
	configureFixturePeerForwarder(forwarder, &tls.Config{RootCAs: material.roots})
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
	if len(forwarder.peerCapacity) != 0 {
		t.Fatal("unsupported peer retained optimization capacity")
	}
}

func TestServicePeerOptimizationExhaustionUsesOrdinaryForwarding(t *testing.T) {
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
			return errors.New("exhausted optimization offered a peer")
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
	configureFixturePeerForwarder(forwarder, &tls.Config{RootCAs: material.roots})
	forwarder.peerCapacity <- struct{}{}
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
	if len(forwarder.peerCapacity) != 1 {
		t.Fatal("fallback released another peer's capacity")
	}
	<-forwarder.peerCapacity
}

func configureFixturePeerForwarder(f *Forwarder, roots *tls.Config) {
	f.peerTLS = roots
	f.peerMode = pathselection.Auto
	f.peerCapacity = make(chan struct{}, 1)
	f.peers = make(map[*servicePeerConn]struct{})
}
