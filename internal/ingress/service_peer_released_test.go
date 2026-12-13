package ingress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/madebyentropy/tnl/internal/testutil/releasedforwarding"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestServicePeerReleasedParticipantsPreserveOrdinaryTraffic(t *testing.T) {
	for _, test := range []struct {
		name             string
		relay, publisher bool
	}{
		{"upgraded relay and released publisher", false, true},
		{"released relay and upgraded publisher", true, false},
		{"released relay and released publisher", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var publisher *releasedforwarding.Session
			relayReady := make(chan *releasedforwarding.Session, 1)
			options := admissionTransportObservers{}
			if test.publisher {
				options.publisherTransport = func(session muxsession.Session) muxsession.Session {
					publisher = &releasedforwarding.Session{Session: session, Publisher: true}
					return publisher
				}
			}
			if test.relay {
				options.relayTransport = func(session muxsession.Session) muxsession.Session {
					released := &releasedforwarding.Session{Session: session, SkipControl: true}
					relayReady <- released
					return released
				}
			}
			f := newAdmissionTransportFixture(t, options)
			f.header.Peer = &tunnelv1.ServicePeerOffer{ServerName: "app.example"}
			configureFixtureSharedPeerForwarder(t, f.forwarder, &tls.Config{}, f.relay, f.header)
			f.assertOrdinaryTraffic(t, false, f.openPeerFallback)
			if test.relay {
				relay := ingressAwait(t, relayReady)
				if relay.Probes.Load() != 1 || relay.Ordinary.Load() != 1 {
					t.Fatal("released relay did not receive only the probe and ordinary opening")
				}
			}
			if test.publisher {
				probes := int32(1)
				if test.relay {
					probes = 0
				}
				if publisher.Probes.Load() != probes || publisher.Ordinary.Load() != 1 {
					t.Fatal("released publisher received carrier/bootstrap data or duplicate ordinary openings")
				}
			}
		})
	}
}

func (f *admissionTransportFixture) openPeerFallback(ctx context.Context, proxy, initial []byte) (net.Conn, error) {
	owner := &Server{config: Config{SharedPeerDelivery: true, Forwarder: f.forwarder}, backends: make(map[net.Conn]struct{})}
	until, _ := ctx.Deadline()
	return owner.openPrivateRelay(ctx, ctx, f.relay, f.header, proxy, initial, until, nil)
}

// every compatibility boundary uses the same ordinary transcript, source proof,
// half-closes, final-byte check, and authenticated-session reuse assertions.
func (f *admissionTransportFixture) assertOrdinaryTraffic(t *testing.T, rejectOffer bool, open func(context.Context, []byte, []byte) (net.Conn, error)) {
	t.Helper()
	ctx := ingressContext(t)
	proxy, err := proxyproto.Encode(proxyproto.Header{
		Source: netip.MustParseAddrPort("192.0.2.7:40000"), Destination: netip.MustParseAddrPort("203.0.113.1:443"),
	})
	if err != nil {
		t.Fatal(err)
	}
	initial, later := []byte("first visitor bytes"), []byte(" final visitor bytes")
	want := append(append(bytes.Clone(proxy), initial...), later...)
	served := ingressWorker(t, f.closePublisher, func() error {
		if rejectOffer {
			incoming, err := f.publisher.AcceptServiceForwardingStream(ctx)
			if err != nil {
				return err
			}
			if incoming.Header.Peer == nil || incoming.Header.Peer.Mode != tunnelv1.ServicePeerCarrier || incoming.Header.VisitorConnectionID != "" {
				return errors.New("missing shared carrier offer or borrowed visitor identity")
			}
			if err := incoming.Reject(tunnelv1.ServicePeerUnsupported); err != nil {
				return err
			}
		}
		incoming, err := f.publisher.AcceptServiceForwardingStream(ctx)
		if err != nil {
			return err
		}
		defer incoming.Stream().Close()
		h := incoming.Header
		if h.Peer != nil || h.VisitorConnectionID != f.header.VisitorConnectionID ||
			*h.PublicService != *f.header.PublicService || h.SourceIP != f.header.SourceIP {
			return errors.New("fallback changed the ordinary source or visitor authority")
		}
		if err := incoming.Accept(); err != nil {
			return err
		}
		payload, err := io.ReadAll(incoming.Stream())
		if err != nil || !bytes.Equal(payload, want) {
			return errors.Join(err, errors.New("ordinary bytes were lost, replayed or rewritten"))
		}
		if _, err := incoming.Stream().Write(payload); err != nil {
			return err
		}
		return incoming.CloseWrite(ctx)
	})
	connection, err := open(ctx, proxy, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write(later); err != nil {
		t.Fatal(err)
	}
	if err := connection.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(connection)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ordinary final response: %q, %v", got, err)
	}
	if err := ingressAwait(t, served); err != nil {
		t.Fatal(err)
	}
	ingressAwait(t, f.released)
	if f.server.accepted.Load() != 1 || f.publisherServer.accepted.Load() != 1 {
		t.Fatal("capability fallback replaced a healthy authenticated session")
	}
}
