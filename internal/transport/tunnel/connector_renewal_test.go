package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type failedRenewalAcknowledgment struct {
	muxsession.Stream
	err error
}

func (s failedRenewalAcknowledgment) CloseWrite() error {
	return errors.Join(s.Stream.CloseWrite(), s.err)
}

func TestConnectorLegRenewalDenialPreservesAcknowledgmentCloseFailure(t *testing.T) {
	client, server, proof, initial := connectorRenewalPair(t)
	physical := errors.New("independent denial acknowledgment close failure")
	client.control = failedRenewalAcknowledgment{Stream: client.control, err: physical}
	done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
		return server.HandleConnectorLegControl(t.Context(), nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
			return tunnelv1.ConnectorPairLegAccepted{}, &ProtocolError{Code: tunnelv1.Unauthenticated}
		})
	})
	_, err := client.RenewConnectorLeg(t.Context(), "denied", proof, initial)
	if !client.ConnectorLegRenewalDenied(err) || client.ConnectorLegRenewalDeniedOnly(err) || !errors.Is(err, physical) {
		t.Fatal("decoded denial hid its independent acknowledgment close failure", err)
	}
	if err := await(t, done); err == nil {
		t.Fatal("relay denial became success")
	}
}

type observedConnectorStop struct {
	muxsession.Stream
	interrupted chan struct{}
	once        sync.Once
}

func (s *observedConnectorStop) SetDeadline(until time.Time) error {
	err := s.Stream.SetDeadline(until)
	if !until.IsZero() && !until.After(time.Now()) {
		s.once.Do(func() { close(s.interrupted) })
	}
	return err
}

func TestConnectorEnteredRenewalRejectionSurvivesAuthorityStop(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			ctx := tunnelContext(t)
			left, right := realTunnelTransportPair(t, ctx, transport)
			client, server, proof, initial := connectorRenewalTransportPair(t, left, right)
			authority, cancel := context.WithCancel(ctx)
			defer cancel()
			control := &observedConnectorStop{Stream: server.control, interrupted: make(chan struct{})}
			server.control = control
			denial := &ProtocolError{Code: tunnelv1.Unauthenticated}
			done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
				defer server.Close()
				return server.HandleConnectorLegControl(authority, nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
					cancel()
					select {
					case <-control.interrupted:
					case <-ctx.Done():
						return tunnelv1.ConnectorPairLegAccepted{}, ctx.Err()
					}
					return tunnelv1.ConnectorPairLegAccepted{}, denial
				})
			})
			_, err := client.RenewConnectorLeg(ctx, "revoked", proof, initial)
			if !client.ConnectorLegRenewalDeniedOnly(err) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				t.Error("authority stop destroyed the entered rejection", err)
			}
			if err := await(t, done); !errors.Is(err, denial) || !errors.Is(err, context.Canceled) {
				t.Fatal("relay lost its original denial or authority stop", err)
			}
		})
	}
}

func TestConnectorEnteredActivationRejectionSurvivesAuthorityStop(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			ctx := tunnelContext(t)
			left, right := realTunnelTransportPair(t, ctx, transport)
			client, server, _, _ := connectorRenewalTransportPair(t, left, right)
			authority, cancel := context.WithCancel(ctx)
			defer cancel()
			control := &observedConnectorStop{Stream: server.control, interrupted: make(chan struct{})}
			server.control = control
			denial := &ProtocolError{Code: tunnelv1.StaleNetworkBinding}
			done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
				defer server.Close()
				return server.HandleConnectorLegControl(authority, func(context.Context, tunnelv1.ConnectorLegBinding) error {
					cancel()
					select {
					case <-control.interrupted:
					case <-ctx.Done():
						return ctx.Err()
					}
					return denial
				}, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
					t.Error("activation entered renewal")
					return tunnelv1.ConnectorPairLegAccepted{}, nil
				})
			})
			err := client.ActivateConnectorLeg(ctx, "stale")
			var received *ProtocolError
			if !errors.As(err, &received) || received.Code != denial.Code || errors.Is(err, io.EOF) ||
				ConnectorActivationStopped(err, context.Canceled) {
				t.Error("authority stop destroyed or reclassified the entered rejection", err)
			}
			if err := await(t, done); !errors.Is(err, denial) || !errors.Is(err, context.Canceled) {
				t.Fatal("relay lost its original activation denial or authority stop", err)
			}
		})
	}
}

func TestConnectorActivationLosingDeliveryDoesNotDenyAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server, _, _ := connectorRenewalPair(t)
		delivery, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
			return server.HandleConnectorLegControl(delivery, func(context.Context, tunnelv1.ConnectorLegBinding) error {
				cancel()
				return nil
			}, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
				t.Error("activation entered renewal")
				return tunnelv1.ConnectorPairLegAccepted{}, nil
			})
		})
		err := client.ActivateConnectorLeg(t.Context(), "lost")
		var received *ProtocolError
		if !errors.As(err, &received) || received.Code != tunnelv1.Unavailable {
			t.Error("packet loss did not return a retryable activation failure", err)
		}
		if err := await(t, done); !errors.Is(err, context.Canceled) {
			t.Fatal("relay lost the packet cancellation", err)
		}
	})
}

func TestConnectorRejectionKeepsOriginalDeadlineAndDrainBudget(t *testing.T) {
	for _, original := range []time.Duration{0, 250 * time.Millisecond} {
		t.Run(original.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server, proof, _ := connectorRenewalPair(t)
				authority, cancel := context.WithCancel(t.Context())
				defer cancel()
				bound := rejectionDrainTimeout
				if original != 0 {
					bounded, stop := context.WithTimeout(authority, original)
					defer stop()
					authority, bound = bounded, original
				}
				denial := &ProtocolError{Code: tunnelv1.Unauthenticated}
				started := time.Now()
				done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
					return server.HandleConnectorLegControl(authority, nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
						cancel()
						return tunnelv1.ConnectorPairLegAccepted{}, denial
					})
				})
				// the peer sends a valid request but never reads its rejection.
				if err := tunnelv1.WriteControl(client.control, tunnelv1.Message{Type: tunnelv1.ConnectorLegRenew,
					ProtocolVersion: tunnelv1.Version, RequestID: "unread", Role: tunnelv1.Connector, ConnectorPairLegProof: &proof}); err != nil {
					t.Fatal(err)
				}
				err := await(t, done)
				var timeout net.Error
				if !errors.Is(err, denial) || !errors.Is(err, context.Canceled) || !errors.As(err, &timeout) || !timeout.Timeout() ||
					time.Since(started) != bound {
					t.Fatal("rejection lost a failure or changed its original budget", err, time.Since(started), bound)
				}
			})
		})
	}
}

type failedConnectorRejection struct {
	muxsession.Stream
	writeErr, clearErr error
	armed              *atomic.Bool
}

func (s failedConnectorRejection) Write([]byte) (int, error) { return 0, s.writeErr }
func (s failedConnectorRejection) SetDeadline(until time.Time) error {
	err := s.Stream.SetDeadline(until)
	if until.IsZero() && s.armed.Load() {
		err = errors.Join(err, s.clearErr)
	}
	return err
}

func TestConnectorRejectionRetainsIndependentWriteAndDeadlineFailures(t *testing.T) {
	client, server, proof, _ := connectorRenewalPair(t)
	authority, cancel := context.WithCancel(t.Context())
	defer cancel()
	denial := &ProtocolError{Code: tunnelv1.Unauthenticated}
	writeFailure, clearFailure := errors.New("rejection write failed"), errors.New("deadline cleanup failed")
	armed := new(atomic.Bool)
	server.control = failedConnectorRejection{Stream: server.control, writeErr: writeFailure, clearErr: clearFailure, armed: armed}
	done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
		return server.HandleConnectorLegControl(authority, nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
			armed.Store(true)
			cancel()
			return tunnelv1.ConnectorPairLegAccepted{}, denial
		})
	})
	if err := tunnelv1.WriteControl(client.control, tunnelv1.Message{Type: tunnelv1.ConnectorLegRenew,
		ProtocolVersion: tunnelv1.Version, RequestID: "failed", Role: tunnelv1.Connector, ConnectorPairLegProof: &proof}); err != nil {
		t.Fatal(err)
	}
	err := await(t, done)
	for _, cause := range []error{denial, context.Canceled, writeFailure, clearFailure} {
		if !errors.Is(err, cause) {
			t.Errorf("rejection lost %v: %v", cause, err)
		}
	}
}

func TestConnectorRenewalCannotReviveStoppedAuthority(t *testing.T) {
	client, server, proof, initial := connectorRenewalPair(t)
	authority, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
		defer server.Close()
		return server.HandleConnectorLegControl(authority, nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
			cancel()
			return initial, nil
		})
	})
	receipt, err := client.RenewConnectorLeg(t.Context(), "stopped", proof, initial)
	var rejected *ProtocolError
	if !errors.As(err, &rejected) || rejected.Code != tunnelv1.Unavailable || receipt != (tunnelv1.ConnectorPairLegAccepted{}) ||
		client.ConnectorLegRenewalDenied(err) {
		t.Fatal("stopped authority renewed serving or fabricated a subject denial", receipt, err)
	}
	if err := await(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal("relay lost its authority stop", err)
	}
}

func connectorRenewalPair(t *testing.T) (*Session, *Session, tunnelv1.ConnectorPairLegProof, tunnelv1.ConnectorPairLegAccepted) {
	t.Helper()
	left, right := newMemoryPair(t)
	return connectorRenewalTransportPair(t, left, right)
}

func connectorRenewalTransportPair(t *testing.T, left, right muxsession.Session) (*Session, *Session, tunnelv1.ConnectorPairLegProof, tunnelv1.ConnectorPairLegAccepted) {
	t.Helper()
	proof := tunnelv1.ConnectorPairLegProof{PairID: "cpp_1234567890123456789012", DeliveryGeneration: 1,
		ServiceID: "svc_1234567890123456789012", ServiceRunID: "srun_1234567890123456789012", RunNumber: 1,
		PublisherIdentityID: "pub_1234567890123456789012", PublisherConnectionID: "pc_1234567890123456789012", AssignmentRevision: 1,
		RelayServiceID: "relay-a", RelayID: "node-a", RelayRunID: "run-a", RelayLeaseRevision: 1, RequestedAt: time.Now(), Nonce: make([]byte, 32), Signature: make([]byte, 64)}
	receipt := tunnelv1.ConnectorPairLegAccepted{PairID: proof.PairID, DeliveryID: "AQEBAQEBAQEBAQEBAQEBAQ", DeliveryGeneration: 1, BindingState: tunnelv1.ConnectorPeerLegBindingActive,
		SourceIP: "127.0.0.1", ObservedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}
	type result struct {
		session *Session
		err     error
	}
	accepted := tunnelWorker(t, func() { _ = right.Close() }, func() result {
		session, _, err := AcceptWithResult(t.Context(), right, func(context.Context, tunnelv1.Message) (*tunnelv1.ConnectorPairLegAccepted, error) {
			return &receipt, nil
		})
		return result{session, err}
	})
	client, _, err := DialConnector(t.Context(), left, tunnelv1.Message{Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version,
		Role: tunnelv1.Connector, ConnectorPairLegProof: &proof}, receipt.DeliveryID)
	if err != nil {
		t.Fatal(err)
	}
	server := await(t, accepted)
	if server.err != nil {
		t.Fatal(server.err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.session.Close() })
	return client, server.session, proof, receipt
}

func TestConnectorLegRenewalDistinguishesLocalAndPeerWSSClose(t *testing.T) {
	for _, local := range []bool{true, false} {
		name := "peer close"
		if local {
			name = "local close"
		}
		t.Run(name, func(t *testing.T) {
			ctx := tunnelContext(t)
			left, right := realTunnelTransportPair(t, ctx, "wss")
			client, server, proof, initial := connectorRenewalTransportPair(t, left, right)
			request := tunnelWorker(t, func() { _ = server.Close() }, func() error {
				_, err := tunnelv1.ReadControl(server.control)
				return err
			})
			renewal := tunnelWorker(t, func() { _ = client.Close() }, func() error {
				_, err := client.RenewConnectorLeg(ctx, "close", proof, initial)
				return err
			})
			if err := await(t, request); err != nil {
				t.Fatal(err)
			}
			owner := server
			if local {
				owner = client
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			err := await(t, renewal)
			if err == nil || client.ConnectorLegRenewalClosedLocally(err) != local ||
				server.ConnectorLegRenewalClosedLocally(err) ||
				client.ConnectorLegRenewalClosedLocally(errors.Join(err, io.ErrShortWrite)) {
				t.Fatal("renewal misclassified its shutdown", err)
			}
			if local && !errors.Is(err, yamux.ErrSessionShutdown) {
				t.Fatal("local shutdown lost its transport reason", err)
			}
		})
	}
}

func TestConnectorLegRenewalUsesExistingControlAndRejectsSubstitution(t *testing.T) {
	client, server, proof, initial := connectorRenewalPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	done := tunnelWorker(t, func() { cancel(); _ = server.Close() }, func() error {
		return server.HandleConnectorLegControl(ctx, nil, func(_ context.Context, requested tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
			calls++
			if requested.Nonce[0] != byte(calls) {
				t.Error("renewal lost fresh nonce")
			}
			if calls == 1 {
				return tunnelv1.ConnectorPairLegAccepted{}, &ProtocolError{Code: tunnelv1.Unavailable}
			}
			receipt := initial
			receipt.ObservedAt, receipt.ExpiresAt = time.Now(), time.Now().Add(2*time.Minute)
			return receipt, nil
		})
	})
	changed := proof
	changed.AssignmentRevision++
	if _, err := client.RenewConnectorLeg(t.Context(), "wrong", changed, initial); err == nil || client.ConnectorLegRenewalDenied(err) {
		t.Fatal("renewal substituted the original assignment")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := client.RenewConnectorLeg(canceled, "not-written", proof, initial); !errors.Is(err, context.Canceled) || client.Err() != nil {
		t.Fatal("cancellation before the exchange retired a healthy control stream", err)
	}
	for index := 1; index <= 2; index++ {
		proof.Nonce = bytes.Repeat([]byte{byte(index)}, 32)
		proof.RequestedAt = time.Now()
		receipt, err := client.RenewConnectorLeg(t.Context(), "renew", proof, initial)
		if index == 1 {
			var unavailable *ProtocolError
			if !errors.As(err, &unavailable) || unavailable.Code != tunnelv1.Unavailable || client.ConnectorLegRenewalDenied(err) {
				t.Fatal("temporary error lost its synchronized retry boundary", err)
			}
			if !client.ConnectorLegRenewalRetryOnly(err) || server.ConnectorLegRenewalRetryOnly(err) ||
				client.ConnectorLegRenewalRetryOnly(unavailable) || client.ConnectorLegRenewalRetryOnly(errors.Join(err, context.DeadlineExceeded)) {
				t.Fatal("renewal confused a matched retry with a foreign, local or mixed failure", err)
			}
		} else if err != nil || receipt.SourceIP != initial.SourceIP || !receipt.ExpiresAt.After(initial.ExpiresAt) {
			t.Fatal("checked renewal failed", err)
		}
	}
	cancel()
	if err := await(t, done); err == nil || calls != 2 {
		t.Fatal("connector renewal worker did not join", err, calls)
	}
}

func TestConnectorLegRenewalDenialIsBoundToDecodedCurrentSession(t *testing.T) {
	client, server, proof, initial := connectorRenewalPair(t)
	done := tunnelWorker(t, func() { _ = server.Close() }, func() error {
		return server.HandleConnectorLegControl(t.Context(), nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
			return tunnelv1.ConnectorPairLegAccepted{}, &ProtocolError{Code: tunnelv1.Unauthenticated}
		})
	})
	_, err := client.RenewConnectorLeg(t.Context(), "denied", proof, initial)
	if !client.ConnectorLegRenewalDenied(err) || !client.ConnectorLegRenewalDeniedOnly(err) || server.ConnectorLegRenewalDenied(err) ||
		client.ConnectorLegRenewalDenied(&ProtocolError{Code: tunnelv1.Unauthenticated}) {
		t.Fatal("renewal confused decoded authority with local or foreign failure", err)
	}
	physical := errors.New("independent close failure")
	joined := errors.Join(err, physical)
	if !client.ConnectorLegRenewalDenied(joined) || client.ConnectorLegRenewalDeniedOnly(joined) || !errors.Is(joined, physical) {
		t.Fatal("authority observation erased an independent failure", joined)
	}
	if err := await(t, done); err == nil {
		t.Fatal("relay denial became success")
	}
}

func TestConnectorLegRenewalRejectsChangedReceiptSource(t *testing.T) {
	client, server, proof, initial := connectorRenewalPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := tunnelWorker(t, func() { cancel(); _ = server.Close() }, func() error {
		return server.HandleConnectorLegControl(ctx, nil, func(context.Context, tunnelv1.ConnectorPairLegProof) (tunnelv1.ConnectorPairLegAccepted, error) {
			receipt := initial
			receipt.SourceIP = "127.0.0.2"
			return receipt, nil
		})
	})
	if _, err := client.RenewConnectorLeg(t.Context(), "renew", proof, initial); err == nil {
		t.Fatal("renewal rebound the accepted source")
	}
	cancel()
	_ = await(t, done)
}

func TestConnectorLegRenewalRetiresInterruptedControlExchange(t *testing.T) {
	for _, partial := range []bool{false, true} {
		name := "before reply"
		if partial {
			name = "partial reply"
		}
		t.Run(name, func(t *testing.T) {
			client, server, proof, initial := connectorRenewalPair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			received, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			serverDone := tunnelWorker(t, func() { resume(); _ = server.Close() }, func() error {
				request, err := tunnelv1.ReadControl(server.control)
				if err != nil {
					return err
				}
				var frame bytes.Buffer
				if err := tunnelv1.WriteControl(&frame, tunnelv1.Message{Type: tunnelv1.ConnectorLegRenewed,
					ProtocolVersion: tunnelv1.Version, RequestID: request.RequestID, ConnectorPairLegAccepted: &initial}); err != nil {
					return err
				}
				if partial {
					if _, err := server.control.Write(frame.Next(1)); err != nil {
						return err
					}
				}
				close(received)
				<-release
				_, err = io.Copy(server.control, &frame)
				return err
			})
			renewed := tunnelWorker(t, func() { cancel(); _ = client.Close() }, func() error {
				receipt, err := client.RenewConnectorLeg(ctx, "interrupted", proof, initial)
				if receipt != (tunnelv1.ConnectorPairLegAccepted{}) {
					t.Error("interrupted renewal returned authority")
				}
				return err
			})
			select {
			case <-received:
			case <-time.After(time.Second):
				t.Fatal("renewal did not reach the reply barrier")
			}
			cancel()
			if err := await(t, renewed); !errors.Is(err, context.Canceled) {
				t.Fatal("interrupted renewal lost cancellation", err)
			}
			select {
			case <-client.Done():
			default:
				t.Fatal("interrupted renewal left an uncertain control stream reusable")
			}
			resume()
			if err := await(t, serverDone); err == nil {
				t.Fatal("late renewal reply reached the retired connection")
			}
		})
	}
}
