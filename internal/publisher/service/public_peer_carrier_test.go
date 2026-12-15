package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type publicCarrierFixture struct {
	peer    *publicPeer
	claimed *Claimed
	ingress *peer.SharedSession
	header  tunnelv1.ServiceForwardingHeader
	child   [32]byte
	trust   *tls.Config
}

func newPublicCarrierFixture(t *testing.T) publicCarrierFixture {
	t.Helper()
	prepared, bound, ref, trust := privateFixture(t, "127.0.0.1:1")
	now := time.Now()
	bound.authorityObservedAt, bound.authorityStartedAt = now, now
	h := privateHeader(t, ref)
	h.Kind, h.SourceIP, h.VisitorConnectionID, h.PublicService.DestinationPort = tunnelv1.ServicePeerCarrierStream, "", "", 0
	id, err := opaqueid.New(tunnelv1.IngressPeerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	authority, child, err := visitortoken.IssueVisitorSourceAuthority(prepared.sourceKey, tunnelv1.VisitorSourceAuthority{
		ServiceID: h.ServiceID, ServiceRunID: h.ServiceRunID, RunNumber: h.RunNumber, EndpointRevision: 1,
		IngressID: h.PublicService.IngressID, IngressRunID: h.PublicService.IngressRunID, IngressLeaseRevision: h.PublicService.IngressLeaseRevision,
		VisitorPolicyRevision: 1, ValidUntil: now.Add(time.Minute).Unix(),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	h.Peer = &tunnelv1.ServicePeerOffer{ServerName: prepared.managedHostname, Mode: tunnelv1.ServicePeerCarrier, PeerID: id, Revision: 1, Authority: &authority}
	life, cancel := context.WithCancel(t.Context())
	p := &publicPeer{bound: bound, id: id, ingress: *h.PublicService, key: [32]byte{2}, ctx: life, cancel: cancel,
		streams: 4, until: now.Add(time.Minute), paths: [2]*peer.CarrierSlot{peer.NewCarrierSlot(), peer.NewCarrierSlot()},
		carrierGates: [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}}
	bound.publicPeers = map[string]*publicPeer{id: p}
	t.Cleanup(func() {
		cancel()
		for _, path := range p.paths {
			_ = path.Close()
		}
	})
	left, right := make(chan []byte, 64), make(chan []byte, 64)
	outer, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	packets := func(in, out chan []byte) *peer.SharedSession {
		s, err := peer.NewSharedSession(outer, &connectorPacketWire{ctx: outer, cancel: stop, in: in, out: out})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	return publicCarrierFixture{peer: p, header: h, child: child, trust: trust, claimed: &Claimed{packets: packets(left, right)}, ingress: packets(right, left)}
}

type publicCarrierResult struct {
	connection net.Conn
	err        error
}

func (f publicCarrierFixture) activate(ctx context.Context, revision uint64, wrap ...func(net.Conn) net.Conn) <-chan publicCarrierResult {
	return f.open(ctx, revision, func(exchange io.ReadWriter) error {
		return activatePublicCarrier(exchange, f.header.Peer.PeerID, revision)
	}, wrap...)
}

func (f publicCarrierFixture) open(ctx context.Context, revision uint64, ready func(io.ReadWriter) error, wrap ...func(net.Conn) net.Conn) <-chan publicCarrierResult {
	result := make(chan publicCarrierResult, 1)
	go func() {
		client, server := net.Pipe()
		for _, apply := range wrap {
			server = apply(server)
		}
		h := f.header
		offer := *h.Peer
		offer.Revision = revision
		offer.DeliveryKey = bytes.Repeat([]byte{byte(revision)}, 32)
		h.Peer = &offer
		accepted := make(chan error, 1)
		go func() {
			err := f.peer.bound.acceptPublicCarrier(ctx, h, server, f.claimed)
			if err != nil {
				_ = server.Close()
			}
			accepted <- err
		}()
		connection, _, err := bootstrapPublicCarrier(ctx, client, f.trust, h, f.child, f.peer.key, ready)
		if err != nil {
			_ = client.Close()
		}
		result <- publicCarrierResult{connection, errors.Join(err, <-accepted)}
	}()
	return result
}

func bootstrapPublicCarrier(ctx context.Context, raw net.Conn, trust *tls.Config, h tunnelv1.ServiceForwardingHeader, child, key [32]byte, ready func(io.ReadWriter) error) (net.Conn, tunnelv1.ServicePeerInstalled, error) {
	var installed tunnelv1.ServicePeerInstalled
	connection, err := peer.BootstrapCarrier(ctx, raw, trust, false, func(exchange io.ReadWriter) error {
		bootstrap, err := visitortoken.SignServicePeer(child, h, key)
		if err == nil {
			err = tunnelv1.WriteServicePeerBootstrap(exchange, bootstrap)
		}
		if err == nil {
			installed, err = tunnelv1.ReadServicePeerInstalled(exchange)
		}
		if err != nil {
			return err
		}
		if installed.Code != "" {
			return &tunnel.ProtocolError{Code: installed.Code}
		}
		return ready(exchange)
	})
	return connection, installed, err
}

func activatePublicCarrier(exchange io.ReadWriter, id string, revision uint64) error {
	if err := tunnelv1.WriteServicePeerActivation(exchange, tunnelv1.ServicePeerActivation{PeerID: id, Revision: revision}); err != nil {
		return err
	}
	frame, err := tunnelv1.ReadReturnFrame(exchange)
	if err == nil && frame.Kind != tunnelv1.ReturnAccepted {
		return ErrPrivateStream
	}
	return err
}

func TestPublicPeerCarrierInstallationSerializesRevisions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPublicCarrierFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		staged, release, successor := make(chan struct{}), make(chan struct{}), make(chan struct{})
		activateSuccessor := make(chan struct{})
		first := f.open(ctx, 1, func(exchange io.ReadWriter) error {
			close(staged)
			<-release
			return activatePublicCarrier(exchange, f.peer.id, 1)
		})
		<-staged
		second := f.open(ctx, 2, func(exchange io.ReadWriter) error {
			close(successor)
			// the first ingress finishes its local bootstrap before replacement
			// closes its carrier. publisher installation still serializes both.
			select {
			case <-activateSuccessor:
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			return activatePublicCarrier(exchange, f.peer.id, 2)
		})
		synctest.Wait()
		select {
		case <-successor:
			t.Fatal("successor overtook an unjoined installation")
		default:
		}
		close(release)
		a := <-first
		close(activateSuccessor)
		b := <-second
		if a.err != nil || b.err != nil {
			t.Fatal("ordered activation failed", a.err, b.err)
		}
		defer a.connection.Close()
		defer b.connection.Close()
		stale := <-f.activate(ctx, 1)
		if stale.err == nil {
			t.Fatal("stale revision was accepted")
		}
		received := make(chan []byte, 1)
		go func() { packet, _ := f.peer.paths[0].Receive(ctx); received <- packet }()
		packet, err := tunnelv1.SignPeerPacketFrame(tunnelv1.PeerPacket{
			BindingGeneration: 1, Sender: 0, Path: 0, Kind: tunnelv1.PeerData, Sequence: 1, Total: 9, Payload: []byte("successor"),
		}, f.peer.key)
		if err != nil {
			t.Fatal(err)
		}
		h := f.header
		h.Peer.Revision, h.Peer.DeliveryKey = 2, bytes.Repeat([]byte{2}, 32)
		sender, err := f.ingress.RegisterService(h, 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer sender.Close()
		if err := sender.Send(ctx, packet); err != nil {
			t.Fatal(err)
		}
		if got := <-received; !bytes.Equal(got, packet) {
			t.Fatal("older activation displaced the successor")
		}
	})
}

func TestPublicPeerCarrierRechecksActivationAfterReservationWait(t *testing.T) {
	for _, change := range []string{"revision", "authority", "assignment", "canceled"} {
		t.Run(change, func(t *testing.T) {
			f := newPublicCarrierFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result := <-f.open(ctx, 1, func(exchange io.ReadWriter) error {
				revision := uint64(1)
				switch change {
				case "revision":
					revision++
				case "authority":
					f.peer.bound.mu.Lock()
					f.peer.bound.authorityObservedAt = f.header.ExpiresAt.Add(time.Second)
					f.peer.bound.authorityStartedAt = time.Now()
					f.peer.bound.mu.Unlock()
				case "assignment":
					f.peer.bound.mu.Lock()
					f.peer.bound.connections[0].ConnectionAssignmentRevision++
					f.peer.bound.mu.Unlock()
				case "canceled":
					cancel()
				}
				return activatePublicCarrier(exchange, f.peer.id, revision)
			})
			if result.err == nil {
				_ = result.connection.Close()
				t.Fatal("invalid activation installed a carrier")
			}
		})
	}
}

func TestPublicPeerCarrierActivationKeepsLocalAndControlClocksSeparate(t *testing.T) {
	for _, offset := range []time.Duration{-time.Hour, 0, time.Hour} {
		t.Run(offset.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPublicCarrierFixture(t)
				local := time.Now()
				control := local.Add(offset)
				authority := *f.header.Peer.Authority
				authority.ValidUntil = control.Add(time.Minute).Unix()
				var err error
				authority, f.child, err = visitortoken.IssueVisitorSourceAuthority(f.peer.bound.prepared.sourceKey, authority, control)
				if err != nil {
					t.Fatal(err)
				}
				f.header.Peer.Authority = &authority
				f.header.ExpiresAt, f.header.ServingUntil = local.Add(10*time.Second), local.Add(10*time.Second)
				f.peer.bound.authorityObservedAt, f.peer.bound.authorityStartedAt = control, local
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				result := <-f.activate(ctx, 1)
				if result.err != nil {
					t.Fatal("valid carrier rejected with independent control time", result.err)
				}
				_ = result.connection.Close()
				// local setup expiry remains a fence even when control is behind.
				f.peer.revisions[0] = 2
				f.header.Peer.Revision = 2
				f.header.ExpiresAt = local
				if err := f.peer.carrierCurrent(ctx, f.header); err == nil {
					t.Fatal("control clock offset revived expired local setup")
				}
			})
		})
	}
}
