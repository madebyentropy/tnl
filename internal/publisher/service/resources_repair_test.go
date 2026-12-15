package service

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestPublisherResourcesWSSRetainsIdlePeersDuringRepair(t *testing.T) {
	for slot := range uint8(2) {
		t.Run(fmt.Sprintf("slot_%d", slot), func(t *testing.T) {
			f := newSourceForwardingFixture(t)
			limits, err := (ResourceLimits{Streams: 1, HTTPPending: 1, HTTPPendingRelay: 1, ConnectorPeers: 1, IngressPeers: 8}).Resolve(nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
			defer cancel()
			f.bound.resources, f.bound.streamCapacity, f.bound.runContext = limits, limits.Streams, ctx
			claimed, relay := newResourceRepairRelay(t, ctx, f.bound, slot)
			t.Cleanup(func() {
				f.bound.mu.Lock()
				var peers []*publicPeer
				for _, p := range f.bound.publicPeers {
					peers = append(peers, p)
				}
				f.bound.mu.Unlock()
				for _, p := range peers {
					if err := p.Close(); err != nil {
						t.Error("close publisher peer", err)
					}
				}
			})

			// a real ordinary HTTP visitor shares this publisher connection with
			// the idle peers. its run credit is independent of peer admission.
			h := privateHeader(t, claimed.ref)
			h.PublicService.DestinationPort = 443
			unregister, err := relay.RegisterServiceCapacity(ctx, h, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(unregister)
			visitor, err := relay.OpenServiceForwardingStream(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = visitor.Close() })
			if _, err := visitor.Write(publicSourceMetadata(t, f.prepared, h)); err != nil {
				t.Fatal(err)
			}
			secure := tls.Client(visitor, f.verification)
			if err := secure.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(secure)
			request := func() {
				t.Helper()
				if err := secure.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				req, err := http.NewRequest(http.MethodPost, "https://"+f.prepared.managedHostname+"/", strings.NewReader("one delivery"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer application-secret")
				if err := req.Write(secure); err != nil {
					t.Fatal("existing visitor write", err)
				}
				response, err := http.ReadResponse(reader, req)
				if err != nil {
					t.Fatal("existing visitor read", err)
				}
				if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusNoContent {
					t.Fatal("existing visitor response", response.Status, err)
				}
			}
			request()

			var peers []*resourceRepairPeer
			for range limits.IngressPeers {
				p := newResourceRepairPeer(t, ctx, f, h)
				ready, done := p.open(t, ctx, relay, nil)
				if err := claimedAwait(t, ready); err != nil {
					t.Fatal("initial carrier", err)
				}
				p.install(t, claimedAwait(t, done))
				p.connect(t, ctx)
				peers = append(peers, p)
			}
			f.bound.mu.Lock()
			idle := len(f.bound.publicPeers)
			f.bound.mu.Unlock()
			if idle != limits.IngressPeers {
				t.Fatal("idle peers did not reach their independent admission limit", idle)
			}

			// model a lost ingress session whose relay-side carriers still live.
			// each authorized replacement pauses after Installed, before activation
			// retires its predecessor. no extra visitor admission is needed.
			release := make(chan struct{})
			var replacements []<-chan resourceRepairResult
			for i, p := range peers {
				p.header.Peer.Revision++
				ready, done := p.open(t, ctx, relay, release)
				if err := claimedAwait(t, ready); err != nil {
					t.Fatalf("authenticated replacement %d exceeded the outer ceiling: %v", i+1, err)
				}
				replacements = append(replacements, done)
			}
			request()

			// distinct peer exhaustion stays a publisher rejection even while
			// all admitted peers own both a predecessor and a replacement.
			excess := newResourceRepairPeer(t, ctx, f, h)
			ready, done := excess.open(t, ctx, relay, nil)
			var rejected *tunnel.ProtocolError
			if err := claimedAwait(t, ready); !errors.As(err, &rejected) || rejected.Code != tunnelv1.CapacityExceeded {
				t.Fatal("extra peer did not receive capacity_exceeded", err)
			}
			if result := claimedAwait(t, done); result.connection != nil || result.err == nil {
				t.Fatal("extra peer installed a carrier", result.err)
			}

			// untrusted bootstrap contenders do not multiply the repair allowance.
			// the remaining four outer slots are bounded; exhausting them must
			// reset only new work and leave the existing visitor usable.
			var contenders []muxsession.Stream
			for range 4 {
				stream, accepted, err := relay.OpenServiceForwardingDelivery(ctx, excess.header)
				if err != nil || !accepted {
					t.Fatal("remaining outer stream allowance", accepted, err)
				}
				t.Cleanup(func() { _ = stream.Close() })
				contenders = append(contenders, stream)
			}
			stream, _, err := relay.OpenServiceForwardingDelivery(ctx, excess.header)
			if stream != nil {
				_ = stream.Close()
				t.Fatal("untrusted contenders exceeded the bounded outer ceiling")
			}
			if !errors.Is(err, yamux.ErrStreamReset) {
				t.Fatal("outer ceiling did not reject only the new stream", err)
			}
			request()
			for _, contender := range contenders {
				_ = contender.Close()
			}

			close(release)
			for i, done := range replacements {
				peers[i].install(t, claimedAwait(t, done))
			}
			request()
			for _, p := range peers {
				select {
				case <-p.session.Done():
					t.Fatal("repair or excess admission ended an existing peer", p.session.Err())
				default:
				}
			}
			if f.delivered.Load() != 4 {
				t.Fatal("repair changed visitor delivery", f.delivered.Load())
			}
		})
	}
}

// use the run's actual connector and claimed serving owner so a lower configured
// WSS ceiling fails at the transport, before the publisher can read the header.
type resourceRepairRelay struct {
	*tunnel.Session
	packets *peer.SharedSession
}

func newResourceRepairRelay(t *testing.T, ctx context.Context, bound *Bound, slot uint8) (*Claimed, *resourceRepairRelay) {
	t.Helper()
	serverTLS, roots := privateTransportTLS(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	bound.connections[slot].RelayAddress, bound.connections[slot].TlsServerName = listener.Addr().String(), "relay.test"
	ref := bound.prepared.connectionRef(bound.connections[slot])
	type accepted struct {
		session *tunnel.Session
		err     error
	}
	remote := make(chan accepted, 1)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		raw, err := listener.Accept()
		if err != nil {
			remote <- accepted{err: err}
			return
		}
		outer, err := muxsession.AcceptWebSocket(ctx, raw, serverTLS, muxsession.WebSocketConfig{})
		if err != nil {
			_ = raw.Close()
			remote <- accepted{err: err}
			return
		}
		session, _, err := tunnel.Accept(ctx, outer, func(_ context.Context, hello tunnelv1.Message) error {
			if hello.Role != tunnelv1.Publisher || hello.ServiceConnection == nil || *hello.ServiceConnection != ref ||
				hello.Credential != bound.connections[slot].PublisherConnectionCredential {
				return ErrPrivateStream
			}
			return nil
		})
		if err != nil {
			_ = outer.Close()
		}
		remote <- accepted{session, err}
	}()
	t.Cleanup(func() { _ = listener.Close(); claimedAwait(t, joined) })
	options, err := (RunConfig{Resources: bound.resources, TransportTLS: roots, WebSocketOnly: true}).connectionOptions(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := bound.ConnectSlot(ctx, slot, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = claimed.Close() })
	relay := claimedAwait(t, remote)
	if relay.err != nil {
		t.Fatal(relay.err)
	}
	t.Cleanup(func() { _ = relay.session.Close() })
	transport, err := relay.session.BorrowServicePublisherTransport()
	if err != nil {
		t.Fatal(err)
	}
	packets, err := peer.NewDispatchedSharedSession(ctx, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packets.Close() })
	served, capacity := make(chan error, 1), make(chan error, 1)
	go func() { served <- claimed.Serve(ctx) }()
	go func() { capacity <- relay.session.ServeServiceCapacity(ctx) }()
	t.Cleanup(func() {
		if err := claimedAwait(t, served); err != nil {
			t.Error("publisher serving cleanup", err)
		}
		if err := claimedAwait(t, capacity); err != nil {
			t.Error("relay capacity cleanup", err)
		}
	})
	return claimed, &resourceRepairRelay{relay.session, packets}
}

type resourceRepairPeer struct {
	header    tunnelv1.ServiceForwardingHeader
	child     [32]byte
	key       [32]byte
	trust     *tls.Config
	path      *peer.CarrierSlot
	packets   *peer.Endpoint
	transport *peer.SessionTransport
	session   muxsession.Session
	control   *tunnel.PeerControl
	capacity  func(context.Context, tunnelv1.PeerControlMessage) error
	streams   int
}

func newResourceRepairPeer(t *testing.T, ctx context.Context, f *sourceForwardingFixture, header tunnelv1.ServiceForwardingHeader) *resourceRepairPeer {
	t.Helper()
	p := &resourceRepairPeer{header: header, key: [32]byte{2}, trust: f.verification, path: peer.NewCarrierSlot()}
	id, err := opaqueid.New(tunnelv1.IngressPeerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	ingress := *header.PublicService
	ingress.IngressRunID, err = opaqueid.New(opaqueid.IngressRunPrefix)
	if err != nil {
		t.Fatal(err)
	}
	ingress.DestinationPort = 0
	p.header.PublicService = &ingress
	p.header.Kind, p.header.SourceIP, p.header.VisitorConnectionID = tunnelv1.ServicePeerCarrierStream, "", ""
	view, _, _ := f.prepared.policy.Current()
	now := view.AuthorityTime(time.Now())
	authority, child, err := visitortoken.IssueVisitorSourceAuthority(f.prepared.sourceKey, tunnelv1.VisitorSourceAuthority{
		ServiceID: header.ServiceID, ServiceRunID: header.ServiceRunID, RunNumber: header.RunNumber, EndpointRevision: 1,
		IngressID: ingress.IngressID, IngressRunID: ingress.IngressRunID, IngressLeaseRevision: ingress.IngressLeaseRevision,
		VisitorPolicyRevision: view.VisitorPolicyRevision, ValidUntil: now.Add(time.Minute).Unix(),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	p.child = child
	p.header.Peer = &tunnelv1.ServicePeerOffer{ServerName: f.prepared.managedHostname, PeerID: id, Mode: tunnelv1.ServicePeerCarrier, Revision: 1, Authority: &authority}
	paths := [2]peer.Carrier{peer.NewCarrierSlot(), peer.NewCarrierSlot()}
	paths[header.ConnectionSlot] = p.path
	p.packets, err = peer.New(ctx, peer.Config{Key: p.key, Role: 0, Binding: peer.ServiceBinding(id), Paths: paths})
	if err != nil {
		t.Fatal(err)
	}
	p.transport = peer.NewSessionTransport(p.packets)
	t.Cleanup(func() {
		if p.session != nil {
			_ = p.session.Close()
		}
		if p.control != nil {
			_ = p.control.CloseCleanup()
		}
		_ = p.transport.Close()
		_ = p.packets.Close()
	})
	return p
}

type resourceRepairResult struct {
	connection net.Conn
	carrier    peer.Carrier
	installed  tunnelv1.ServicePeerInstalled
	err        error
}

func (p *resourceRepairPeer) open(t *testing.T, ctx context.Context, relay *resourceRepairRelay, hold <-chan struct{}) (<-chan error, <-chan resourceRepairResult) {
	t.Helper()
	h, offer := p.header, *p.header.Peer
	h.Peer = &offer
	offer.DeliveryKey = make([]byte, 32)
	if _, err := rand.Read(offer.DeliveryKey); err != nil {
		t.Fatal(err)
	}
	ready, done, joined := make(chan error, 1), make(chan resourceRepairResult, 1), make(chan struct{})
	go func() {
		defer close(joined)
		var result resourceRepairResult
		notified := false
		defer func() {
			if !notified {
				ready <- result.err
			}
			done <- result
		}()
		raw, accepted, err := relay.OpenServiceForwardingDelivery(ctx, h)
		if err != nil {
			result.err = err
			return
		}
		if !accepted {
			result.err = errors.Join(ErrPrivateStream, raw.Close())
			return
		}
		result.connection, result.installed, result.err = bootstrapPublicCarrier(ctx, raw, p.trust, h, p.child, p.key, func(exchange io.ReadWriter) error {
			notified = true
			ready <- nil
			if hold != nil {
				select {
				case <-hold:
				case <-ctx.Done():
					return context.Cause(ctx)
				}
			}
			return activatePublicCarrier(exchange, h.Peer.PeerID, h.Peer.Revision)
		})
		if result.err == nil {
			result.carrier, result.err = relay.packets.RegisterService(h, 0, nil, nil)
		}
		if result.err != nil {
			result.err = errors.Join(result.err, raw.Close())
		}
	}()
	t.Cleanup(func() { claimedAwait(t, joined) })
	return ready, done
}

func (p *resourceRepairPeer) install(t *testing.T, result resourceRepairResult) {
	t.Helper()
	if result.err != nil {
		t.Fatal("install carrier", result.err)
	}
	p.streams = result.installed.Streams
	if err := p.path.Install(peer.BindServiceLifetime(result.carrier, result.connection)); err != nil {
		t.Fatal(err)
	}
}

func (p *resourceRepairPeer) connect(t *testing.T, ctx context.Context) {
	t.Helper()
	config, err := peer.ServiceSessionConfig(p.streams, true)
	if err != nil {
		t.Fatal(err)
	}
	p.session, _, err = p.transport.Dial(ctx, p.trust, config)
	if err != nil {
		t.Fatal("idle peer session", err)
	}
	ready, err := p.session.OpenStream(ctx)
	if err == nil {
		until, _ := ctx.Deadline()
		err = ready.SetDeadline(until)
	}
	if err == nil {
		err = tunnelv1.WriteServicePeerReady(ready)
	}
	if err == nil {
		var reply tunnelv1.ReturnFrame
		reply, err = tunnelv1.ReadReturnFrame(ready)
		if err == nil && reply.Kind != tunnelv1.ReturnAccepted {
			err = ErrPrivateStream
		}
	}
	if err != nil {
		t.Fatal("idle peer readiness", err)
	}
	if err := ready.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	handler := p.capacity
	if handler == nil {
		handler = func(context.Context, tunnelv1.PeerControlMessage) error { return ErrPrivateStream }
	}
	p.control, err = tunnel.NewPeerControl(ctx, ready, peer.ServiceControlLimit(p.streams), handler)
	if err != nil {
		t.Fatal(err)
	}
}
