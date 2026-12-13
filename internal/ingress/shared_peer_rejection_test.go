package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestSharedPeerBootstrapRejectionPreservesCleanupAndNeverDowngrades(t *testing.T) {
	for _, code := range []tunnelv1.ErrorCode{tunnelv1.CapacityExceeded, tunnelv1.InvalidMessage, tunnelv1.ServicePeerUnsupported} {
		t.Run(string(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 0)
				independent := errors.New("rejected bootstrap physical close failed")
				rejection := &tunnel.ProtocolError{Code: code}
				replied := make(chan error, 1)
				transport := newRepairTestSession(f.ctx, func(stream net.Conn, index int) {
					if index == 0 {
						if _, err := tunnelv1.ReadControl(stream); err != nil {
							t.Error(err)
							return
						}
						_ = tunnelv1.WriteControl(stream, tunnelv1.Message{Type: tunnelv1.HelloAccepted, ProtocolVersion: tunnelv1.Version})
						<-f.ctx.Done()
						return
					}
					h, err := readRepairFixtureHeader(stream)
					if err == nil {
						_, err = tunnelv1.ReadInitialBytes(stream)
					}
					if err == nil {
						err = tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted})
					}
					if err != nil {
						replied <- err
						return
					}
					call, cancel := context.WithDeadline(f.ctx, h.ExpiresAt)
					defer cancel()
					_, err = peer.BootstrapCarrier(call, repairReplyConn{stream}, f.trust, true, func(exchange io.ReadWriter) error {
						bootstrap, err := tunnelv1.ReadServicePeerBootstrap(exchange)
						if err == nil {
							err = visitortoken.VerifyServicePeer([32]byte{1}, h, bootstrap, time.Now())
						}
						if err != nil {
							return err
						}
						if err := tunnelv1.WriteServicePeerInstalled(exchange, tunnelv1.ServicePeerInstalled{Code: code}); err != nil {
							return err
						}
						return rejection
					})
					replied <- err
				})
				transport.closeStream = func(index int) error {
					if index != 0 {
						return independent
					}
					return nil
				}
				session, err := tunnel.Dial(f.ctx, transport, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version,
					Role: tunnelv1.Ingress, Credential: forwardingClusterSecret})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.cancel(); _ = session.Close() })
				relay := f.state.Relays[1]
				target := relayTarget{address: relay.InternalRelayAddress, serverName: relay.TlsServerName, relayServiceID: relay.RelayServiceId,
					relayID: relay.RelayId, relayRunID: relay.RelayRunId, relayLeaseRevision: uint64(relay.RelayLeaseRevision)}
				f.p.owner.sessions[target.key()].session = session
				err = f.p.openCarrier(f.ctx, f.state, relay, nil)
				var rejected *tunnel.ProtocolError
				var cleanup *tunnel.SessionCleanupError
				var unsupported *unsupportedPeerCarrierError
				if !errors.As(err, &rejected) || rejected.Code != code || !errors.As(err, &cleanup) ||
					!errors.Is(err, independent) || errors.As(err, &unsupported) {
					t.Fatal("bootstrap rejection lost classification, cleanup, or retry boundary", err)
				}
				if err := ingressAwait(t, replied); !errors.Is(err, rejection) {
					t.Fatal("verified bootstrap rejection failed", err)
				}
				if f.p.carriers[1] != nil || f.batches.Load() != 0 || f.activations.Load() != 0 {
					t.Fatal("rejection continued into reservation or activation")
				}
				if cleanup := f.p.cleanup.Err(); !errors.Is(cleanup, independent) {
					t.Fatal("repair owner lost rejected-carrier cleanup", cleanup)
				}
				f.assertSurvivor(t)
			})
		})
	}
}
