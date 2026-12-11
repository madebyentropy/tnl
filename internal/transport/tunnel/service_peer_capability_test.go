package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/releasedforwarding"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

func TestServicePeerUnsupportedOnly(t *testing.T) {
	unsupported := &ProtocolError{Code: tunnelv1.ServicePeerUnsupported}
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unsupported", unsupported, true},
		{"wrapped", fmt.Errorf("opening: %w", unsupported), true},
		{"joined same rejection", errors.Join(unsupported, unsupported), true},
		{"invalid message", &ProtocolError{Code: tunnelv1.InvalidMessage}, false},
		{"canceled", errors.Join(unsupported, context.Canceled), false},
		{"EOF", errors.Join(unsupported, io.EOF), false},
		{"transport", errors.Join(unsupported, errors.New("transport failed")), false},
		{"cleanup wrapper", &SessionCleanupError{Err: unsupported}, false},
		{"cleanup joined", errors.Join(unsupported, &SessionCleanupError{Err: io.ErrClosedPipe}), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ServicePeerUnsupportedOnly(test.err); got != test.want {
				t.Fatal("capability fallback classification changed", got, test.err)
			}
		})
	}
}

func TestServicePeerCapabilityRealTransports(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		for _, role := range []tunnelv1.PeerRole{tunnelv1.Ingress, tunnelv1.Publisher} {
			for _, released := range []bool{false, true} {
				t.Run(transport+"/"+string(role)+map[bool]string{false: "/upgraded", true: "/rc10"}[released], func(t *testing.T) {
					ctx := tunnelContext(t)
					ordinary := serviceStreamHeader()
					ref := ServiceForwardingRef(ordinary)
					hello := ingressBoundsHello()
					if role == tunnelv1.Publisher {
						hello.Role, hello.ServiceConnection = role, &ref
					}
					sender, receiver := realTunnelPairWithHello(t, transport, hello)
					if role == tunnelv1.Publisher {
						sender, receiver = receiver, sender
					}
					if released {
						receiver.transport = &releasedforwarding.Session{Session: receiver.transport, Publisher: role == tunnelv1.Publisher}
					}
					accept := func() (*IncomingServiceForwardingStream, error) {
						return receiver.AcceptServiceForwardingStream(ctx)
					}
					if role == tunnelv1.Publisher {
						dispatcher, err := NewServiceStreamDispatcher(ctx, receiver, nil)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := dispatcher.Close(); err != nil {
								t.Error(err)
							}
						})
						accept = func() (*IncomingServiceForwardingStream, error) {
							return receiver.AcceptDispatchedServiceForwardingStream(ctx, dispatcher)
						}
					}
					done := tunnelWorker(t, func() { _ = receiver.Close() }, func() error {
						incoming, err := accept()
						if err != nil {
							return err
						}
						defer incoming.Stream().Close()
						if (incoming.Header.Peer == nil) != released {
							return errors.New("capability changed the selected framing")
						}
						if released {
							err = incoming.Accept()
						} else {
							err = incoming.AcceptPeer()
						}
						if err != nil {
							return err
						}
						var body [4]byte
						if _, err := io.ReadFull(incoming.Stream(), body[:]); err != nil || string(body[:]) != "data" {
							return errors.Join(err, errors.New("post-admission bytes changed"))
						}
						if _, err := incoming.Stream().Write(body[:]); err != nil {
							return err
						}
						return incoming.CloseWrite(ctx)
					})
					carrier := ordinary
					admission := *ordinary.PublicService
					admission.DestinationPort = 0
					carrier.PublicService = &admission
					carrier.Kind, carrier.SourceIP, carrier.VisitorConnectionID = tunnelv1.ServicePeerCarrierStream, "", ""
					carrier.Peer = &tunnelv1.ServicePeerOffer{
						Mode: tunnelv1.ServicePeerCarrier, PeerID: boundsID(tunnelv1.IngressPeerPrefix), Revision: 1, ServerName: "app.example",
						Authority: &tunnelv1.VisitorSourceAuthority{
							ServiceID: carrier.ServiceID, ServiceRunID: carrier.ServiceRunID, RunNumber: carrier.RunNumber, EndpointRevision: 1,
							IngressID: admission.IngressID, IngressRunID: admission.IngressRunID, IngressLeaseRevision: admission.IngressLeaseRevision,
							VisitorPolicyRevision: 1, ValidUntil: carrier.ExpiresAt.Unix(), MAC: bytes.Repeat([]byte{1}, 32),
						},
					}
					stream, peer, err := sender.OpenServiceForwardingDelivery(ctx, carrier)
					if released {
						var rejection *ProtocolError
						if stream != nil || !errors.As(err, &rejection) || rejection.Code != tunnelv1.ServicePeerUnsupported {
							t.Fatal("released participant did not explicitly reject before the carrier header", err)
						}
						stream, peer, err = sender.OpenServiceForwardingDelivery(ctx, ordinary)
					}
					if err != nil || peer == released {
						t.Fatal("capability did not preserve the appropriate framing", peer, err)
					}
					defer stream.Close()
					if _, err := stream.Write([]byte("data")); err != nil {
						t.Fatal(err)
					}
					reply, err := io.ReadAll(stream)
					if err != nil || string(reply) != "data" {
						t.Fatal("framing lost its response", string(reply), err)
					}
					if err := await(t, done); err != nil {
						t.Fatal(err)
					}
					if sender.Err() != nil || receiver.Err() != nil {
						t.Fatal("capability negotiation closed the authenticated session")
					}
				})
			}
		}
	}
}

func TestServicePeerCapabilityRequiresConclusivePreHeaderReply(t *testing.T) {
	for _, outcome := range []string{"released rejection", "EOF", "timeout", "canceled", "capacity", "authority", "ordinary acceptance", "accepted then invalid header"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, remote := newMemoryPair(t)
				sender := &Session{transport: local}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				done := tunnelWorker(t, func() { _ = remote.Close() }, func() error {
					stream, err := remote.AcceptStream(ctx)
					if err != nil {
						return err
					}
					defer stream.Close()
					var prefix [4]byte
					if _, err := io.ReadFull(stream, prefix[:]); err != nil || prefix != [4]byte{} {
						return errors.Join(err, errors.New("carrier header preceded capability proof"))
					}
					frame := tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnRejected, Code: tunnelv1.InvalidMessage}
					switch outcome {
					case "EOF":
						return nil
					case "timeout", "canceled":
						if outcome == "canceled" {
							cancel()
						}
						<-ctx.Done()
						return nil
					case "capacity":
						frame.Code = tunnelv1.CapacityExceeded
					case "authority":
						frame.Code = tunnelv1.Unauthenticated
					case "ordinary acceptance":
						frame.Kind, frame.Code = tunnelv1.ReturnAccepted, ""
					case "accepted then invalid header":
						if err := tunnelv1.WriteReturnFrame(stream, tunnelv1.ReturnFrame{Kind: tunnelv1.ReturnPeerAccepted}); err != nil {
							return err
						}
						var header [1]byte
						if _, err := io.ReadFull(stream, header[:]); err != nil || header[0] != 'H' {
							return errors.Join(err, errors.New("missing post-probe header"))
						}
					}
					return tunnelv1.WriteReturnFrame(stream, frame)
				})
				stream, _, err := sender.openStream(ctx, func(w muxsession.Stream) (int, error) {
					if err := probeServicePeer(w); err != nil {
						return 0, err
					}
					_, err := w.Write([]byte("H"))
					return 0, err
				})
				var rejected *ProtocolError
				unsupported := errors.As(err, &rejected) && rejected.Code == tunnelv1.ServicePeerUnsupported
				var opening *OpeningError
				if stream != nil || err == nil || unsupported != (outcome == "released rejection") ||
					!errors.As(err, &opening) || opening.VisitorBytes != 0 || opening.Committed {
					t.Fatal("ambiguous or post-capability failure changed the fallback boundary", err)
				}
				if err := await(t, done); err != nil {
					t.Fatal(err)
				}
				if sender.Err() != nil {
					t.Fatal("probe retired the authenticated session")
				}
			})
		})
	}
}
