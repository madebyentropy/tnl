package stream

import (
	"context"
	"errors"
	"io"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil/transporttest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type renewalControl struct {
	Control
	renew func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error)
}

func (c renewalControl) RenewConnectorPeerPair(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
	return c.renew(ctx, service, body)
}

func TestConnectorRefreshRenewsPinnedPairWithoutReselectionOrPermissionRPC(t *testing.T) {
	t.Run("bootstrap", func(t *testing.T) {
		f := newConnectorFixture(t, "quic")
		var selections, permissions atomic.Int64
		control, err := NewControlWithConfig(ControlConfig{Signer: f.ConnectorSigner, Pair: f.PrepareConnectorPeerPair, RebindPair: f.RebindConnectorPeerPair, RetirePair: f.RetireConnectorPeerPair,
			Resolve: func(ctx context.Context, service string) (Run, error) {
				if selections.Add(1) != 1 {
					return Run{}, ErrServiceConnection
				}
				return f.ResolveService(ctx, service)
			},
			Permission: func(ctx context.Context, service string) (controlv1.VisitorTokenResponse, error) {
				if permissions.Add(1) != 1 {
					return controlv1.VisitorTokenResponse{}, ErrServiceConnection
				}
				return f.VisitorPermission(ctx, service)
			},
			RenewPair: f.RenewConnectorPeerPair, Close: f.Close})
		if err != nil {
			t.Fatal(err)
		}
		config := f.config
		config.Control = control
		setup, stop := context.WithTimeout(t.Context(), 3*time.Second)
		defer stop()
		p, err := prepareConnectorConnection(t.Context(), setup, config, f.device)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close(context.WithoutCancel(t.Context()))
		if selections.Load() != 1 || permissions.Load() != 1 {
			t.Fatal("preparation repeated selection or permission")
		}
	})
	t.Run("renewal", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newConnectorDeadlineOwner(t)
			var selections, permissions, renewals atomic.Int64
			control, err := NewControlWithConfig(ControlConfig{
				Signer: func(context.Context, string) (Signer, error) { return p.signer, nil },
				Resolve: func(context.Context, string) (Run, error) {
					selections.Add(1)
					return Run{}, ErrServiceConnection
				},
				Permission: func(context.Context, string) (controlv1.VisitorTokenResponse, error) {
					permissions.Add(1)
					return controlv1.VisitorTokenResponse{}, ErrServiceConnection
				},
				Pair: func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPair, error) {
					return controlv1.ConnectorPeerPair{}, ErrServiceConnection
				},
				RenewPair: func(context.Context, string, controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
					renewals.Add(1)
					renewal := controlv1.ConnectorPeerPairRenewal{
						Pair: p.pair, RunValidUntil: p.run.ValidUntil, VisitorPermission: p.permission,
						Protocol: controlv1.ServiceProtocol(p.run.Protocol), TrustRevision: p.run.TrustRevision, Endpoint: *p.run.Endpoint,
					}
					renewal.Pair.ObservedAt = time.Now()
					return renewal, nil
				},
				RebindPair: func(context.Context, string, string, controlv1.ConnectorPeerPairRebindRequest) (controlv1.ConnectorPeerPairRebindState, error) {
					return controlv1.ConnectorPeerPairRebindState{}, ErrServiceConnection
				},
				RetirePair: func(context.Context, string, string, controlv1.ConnectorPeerPairRetireRequest) (controlv1.ConnectorPeerPairRetirement, error) {
					return controlv1.ConnectorPeerPairRetirement{}, ErrServiceConnection
				},
				Close: func(context.Context) error { return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			p.config.Control = control
			p.mu.Lock()
			// the same publisher report must not recover time already spent by its
			// first observation, even when the later control reply has less transit.
			p.preparedUntil = p.preparedUntil.Add(-time.Second)
			installation, pair, changed := p.preparedUntil, p.pair, p.changed
			p.mu.Unlock()
			done := make(chan struct{})
			go func() { defer close(done); p.refresh() }()
			defer func() { p.cancel(context.Canceled); <-done }()
			select {
			case <-changed:
			case <-p.ctx.Done():
				t.Fatal("renewal required a separate selection or permission RPC", context.Cause(p.ctx))
			case <-time.After(3 * time.Second):
				t.Fatal("pair renewal did not publish its coherent authority")
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if selections.Load() != 0 || permissions.Load() != 0 || renewals.Load() != 1 || p.pair.PairId != pair.PairId || p.pair.Key != pair.Key {
				t.Fatal("refresh reselected authority or changed the pinned pair")
			}
			if !p.pair.ObservedAt.After(pair.ObservedAt) || !p.run.ValidUntil.Equal(p.until) || !p.permission.ExpiresAt.Equal(p.until) {
				t.Fatal("refresh did not install one coherent renewal observation")
			}
			if p.preparedUntil.After(installation) {
				t.Fatal("pair renewal extended an unchanged publisher installation report")
			}
		})
	})
}

func TestConnectorPairRenewalRepeatsExactProofAndSpendsTransit(t *testing.T) {
	f := newConnectorFixture(t, "quic")
	pair, _, _, _, err := prepareConnectorPair(t.Context(), f, f.device, f.run, "renewal-owner")
	if err != nil {
		t.Fatal(err)
	}
	var first controlv1.ConnectorPeerPairRequest
	var calls int
	var reply controlv1.ConnectorPeerPairRenewal
	var lastCall time.Time
	control := renewalControl{renew: func(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
		calls++
		if calls == 1 {
			first = body
			reply, err = f.RenewConnectorPeerPair(ctx, service, body)
			if err != nil {
				return reply, err
			}
			return controlv1.ConnectorPeerPairRenewal{}, io.ErrUnexpectedEOF
		}
		if !reflect.DeepEqual(first, body) {
			t.Fatal("uncertain renewal re-signed or changed its original request")
		}
		lastCall = time.Now()
		return reply, nil
	}}
	_, until, err := renewConnectorPair(t.Context(), control, f.device, f.run, "renewal-owner", pair)
	if err != nil || calls != 2 {
		t.Fatal("uncertain renewal did not recover its committed result", err)
	}
	interval := reply.Pair.ExpiresAt.Sub(reply.Pair.ObservedAt)
	if until.After(lastCall.Add(interval - 90*time.Millisecond)) {
		t.Fatal("renewal retry recovered transit time instead of spending the original interval")
	}
}

func TestConnectorOpeningPreparationExpiryIsNotResourceCleanup(t *testing.T) {
	for _, kind := range []string{"local signing", "caller stop", "invalid signature", "entered control deadline", "joined cleanup"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newConnectorDeadlineOwner(t)
				until := time.Now().Add(time.Second)
				p.until, p.preparedUntil, p.reportedUntil = until, until, until
				p.run.ValidUntil, p.permission.ExpiresAt, p.pair.ExpiresAt = until, until, until
				p.pair.PublisherPreparedUntil = new(until)
				originalUntil, originalOpening := p.until, p.openings[0]
				var signing context.Context
				sign := p.signer.Sign
				p.signer.Sign = func(message []byte) ([]byte, error) {
					signature, err := sign(message)
					if signing != nil {
						if kind == "caller stop" {
							p.cancel(context.Canceled)
						} else {
							<-signing.Done()
							p.cancel(&connectorAuthorityExpiry{owner: p, until: originalUntil})
						}
						if kind == "invalid signature" {
							signature[0] ^= 1
						}
					}
					return signature, err
				}
				calls := 0
				p.config.Control = renewalControl{renew: func(ctx context.Context, _ string, _ controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
					calls++
					if kind == "entered control deadline" {
						<-ctx.Done()
						p.cancel(&connectorAuthorityExpiry{owner: p, until: originalUntil})
						return controlv1.ConnectorPeerPairRenewal{}, context.DeadlineExceeded
					}
					signing = ctx
					return controlv1.ConnectorPeerPairRenewal{
						Pair: p.pair, RunValidUntil: p.run.ValidUntil, VisitorPermission: p.permission,
						Protocol: controlv1.ServiceProtocol(p.run.Protocol), TrustRevision: p.run.TrustRevision, Endpoint: *p.run.Endpoint,
					}, nil
				}}
				err := p.refreshAuthority()
				independent := errors.New("independent local close failure")
				if kind == "joined cleanup" {
					err = errors.Join(err, &CleanupError{Err: independent})
				}
				p.recordLegRecoveryFailure(err, context.Cause(p.ctx))
				if calls != 1 || p.until != originalUntil || !reflect.DeepEqual(p.openings[0], originalOpening) {
					t.Fatal("expired preparation changed authority or published new openings", calls, err)
				}
				switch kind {
				case "caller stop":
					if p.useErr != nil || p.servingErr != nil || !errors.Is(err, context.Canceled) {
						t.Fatal("local caller stop became failed serving or cleanup", err, p.servingErr, p.useErr)
					}
				case "local signing":
					if p.useErr != nil || !errors.Is(p.servingErr, context.DeadlineExceeded) {
						t.Fatal("local signing stop became resource cleanup or lost expiry", p.servingErr, p.useErr)
					}
				case "invalid signature":
					if !errors.Is(p.useErr, ErrServiceConnection) {
						t.Fatal("expiry hid an independent signing failure", err, p.useErr)
					}
				case "entered control deadline":
					if !errors.Is(p.useErr, context.DeadlineExceeded) {
						t.Fatal("local preparation classification hid a failed control call", err, p.useErr)
					}
				case "joined cleanup":
					if !errors.Is(p.useErr, independent) {
						t.Fatal("local preparation classification hid joined cleanup", err, p.useErr)
					}
				}
			})
		})
	}
}

func TestConnectorPairRenewalUsesShiftedAuthorityClock(t *testing.T) {
	f := newConnectorFixture(t, "quic")
	pair, _, _, _, err := prepareConnectorPair(t.Context(), f, f.device, f.run, "renewal-owner")
	if err != nil {
		t.Fatal(err)
	}
	for _, shift := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(shift.String(), func(t *testing.T) {
			previous := pair
			previous.ObservedAt, previous.ExpiresAt = pair.ObservedAt.Add(shift), pair.ExpiresAt.Add(shift)
			var reply controlv1.ConnectorPeerPairRenewal
			control := renewalControl{renew: func(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
				reply, err = f.RenewConnectorPeerPair(ctx, service, body)
				if err != nil {
					return reply, err
				}
				reply.Pair.ObservedAt = time.Now().Add(shift)
				reply.Pair.ExpiresAt = reply.Pair.ObservedAt.Add(time.Minute)
				reply.Pair.PublisherPreparedUntil = new(reply.Pair.ObservedAt.Add(50 * time.Second))
				reply.RunValidUntil = reply.Pair.ObservedAt.Add(40 * time.Second)
				reply.VisitorPermission.ExpiresAt = reply.Pair.ObservedAt.Add(30 * time.Second)
				return reply, nil
			}}
			before := time.Now()
			renewed, until, err := renewConnectorPair(t.Context(), control, f.device, f.run, "renewal-owner", previous)
			if err != nil {
				t.Fatal("live authority interval was compared with the local wall clock", err)
			}
			if !reflect.DeepEqual(renewed, reply) {
				t.Fatal("deadline validation changed the authority response or signed token bytes")
			}
			permissionUntil := until.Add(renewed.VisitorPermission.ExpiresAt.Sub(renewed.Pair.ExpiresAt))
			if !permissionUntil.After(before.Add(29*time.Second)) || permissionUntil.After(time.Now().Add(30*time.Second)) {
				t.Fatal("renewal did not anchor the permission interval to local request start")
			}
		})
	}
}

func TestConnectorPairRenewalRejectsPermissionIntervalSpentInTransit(t *testing.T) {
	f := newConnectorFixture(t, "quic")
	pair, _, _, _, err := prepareConnectorPair(t.Context(), f, f.device, f.run, "renewal-owner")
	if err != nil {
		t.Fatal(err)
	}
	control := renewalControl{renew: func(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
		reply, err := f.RenewConnectorPeerPair(ctx, service, body)
		reply.Pair.ObservedAt = time.Now().Add(time.Hour)
		reply.Pair.ExpiresAt = reply.Pair.ObservedAt.Add(time.Minute)
		reply.Pair.PublisherPreparedUntil = nil
		reply.RunValidUntil = reply.Pair.ExpiresAt
		reply.VisitorPermission.ExpiresAt = reply.Pair.ObservedAt.Add(100 * time.Millisecond)
		timer := time.NewTimer(150 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return controlv1.ConnectorPeerPairRenewal{}, context.Cause(ctx)
		case <-timer.C:
			return reply, err
		}
	}}
	if _, _, err := renewConnectorPair(t.Context(), control, f.device, f.run, "renewal-owner", pair); err == nil {
		t.Fatal("future authority timestamp revived a permission interval already spent in transit")
	}
}

func TestConnectorPairRenewalPreservesExpiredCallCause(t *testing.T) {
	f := newConnectorFixture(t, "quic")
	pair, _, _, _, err := prepareConnectorPair(t.Context(), f, f.device, f.run, "renewal-owner")
	if err != nil {
		t.Fatal(err)
	}
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled, errors.New("caller stopped renewal")} {
		t.Run(cause.Error(), func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			control := renewalControl{renew: func(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
				reply, err := f.RenewConnectorPeerPair(ctx, service, body)
				// a successful reply races the call's cancellation before validation.
				cancel(cause)
				return reply, err
			}}
			_, until, err := renewConnectorPair(ctx, control, f.device, f.run, "renewal-owner", pair)
			if !errors.Is(err, cause) || !until.IsZero() {
				t.Fatalf("spent call lost its cause or installed authority: until=%s error=%v", until, err)
			}
			if cause == context.DeadlineExceeded && !connectorTemporary(err) {
				t.Fatal("short renewal timeout became a terminal owner rejection", err)
			}
		})
	}
}

func TestConnectorRenewalReplyAfterCallTimeoutRetainsApplication(t *testing.T) {
	for _, transport := range []string{"quic", "wss"} {
		transporttest.RunSimulated(t, transport, func(t *testing.T) {
			var renewals atomic.Int32
			retried := make(chan struct{})
			f := newSimulatedConnectorFixture(t, transport, func(f *connectorFixture, config *Config) {
				config.Control = renewalControl{Control: f, renew: func(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
					reply, err := f.RenewConnectorPeerPair(ctx, service, body)
					switch renewals.Add(1) {
					case 1:
						<-ctx.Done()
					case 2:
						close(retried)
					}
					return reply, err
				}}
			})
			local := f.local(t)
			exchange := func(message string) {
				t.Helper()
				_ = local.SetDeadline(time.Now().Add(time.Second))
				if _, err := io.WriteString(local, message); err != nil {
					t.Fatal(err)
				}
				response := make([]byte, len(message))
				if _, err := io.ReadFull(local, response); err != nil || string(response) != message {
					t.Fatal("renewal timeout closed the retained application", err)
				}
				_ = local.SetDeadline(time.Time{})
			}
			exchange("before renewal")
			select {
			case <-retried:
			case <-f.finished:
				t.Fatal("short call timeout retired the connection owner", f.serveErr)
			case <-time.After(6 * time.Second):
				t.Fatal("timed-out authority call did not retry")
			}
			exchange("after renewal")
			if f.opened.Load() != 1 || f.assignments[0].Load() != 1 || f.assignments[1].Load() != 1 {
				t.Fatal("renewal timeout replaced the application or relay connections")
			}
		})
	}
}

func TestConnectorPairRenewalRejectsChangedBindingAndExpiredAuthority(t *testing.T) {
	f := newConnectorFixture(t, "quic")
	pair, _, _, _, err := prepareConnectorPair(t.Context(), f, f.device, f.run, "renewal-owner")
	if err != nil {
		t.Fatal(err)
	}
	for _, boundary := range []string{"service", "run", "run number", "publisher", "subject", "pair", "delivery", "generation", "key", "relay", "run expiry", "permission scope", "permission revision missing", "permission revision zero", "permission revision mismatch", "permission expiry", "permission extension", "installation extension"} {
		t.Run(boundary, func(t *testing.T) {
			control := renewalControl{renew: func(ctx context.Context, service string, body controlv1.ConnectorPeerPairRequest) (controlv1.ConnectorPeerPairRenewal, error) {
				reply, err := f.RenewConnectorPeerPair(ctx, service, body)
				reply.Pair.Relays = append([]controlv1.ConnectorPeerPairRelay(nil), reply.Pair.Relays...)
				switch boundary {
				case "service":
					reply.Pair.ServiceId = "different"
				case "run":
					reply.Pair.ServiceRunId = "different"
				case "run number":
					reply.Pair.RunNumber++
				case "publisher":
					reply.Pair.PublisherIdentityId = "different"
				case "subject":
					reply.Pair.Subject.DeviceId = new("different")
				case "pair":
					reply.Pair.PairId = "different"
				case "delivery":
					reply.Pair.DeliveryId = "AgICAgICAgICAgICAgICAg"
				case "generation":
					reply.Pair.DeliveryGeneration++
				case "key":
					reply.Pair.Key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
				case "relay":
					reply.Pair.Relays[0].AssignmentRevision++
				case "run expiry":
					reply.RunValidUntil = reply.Pair.ObservedAt
				case "permission scope":
					reply.VisitorPermission.Resource.Id = "different"
				case "permission revision missing":
					reply.VisitorPermission.ServiceTrustRevision = nil
				case "permission revision zero":
					reply.VisitorPermission.ServiceTrustRevision = new(int64(0))
				case "permission revision mismatch":
					reply.VisitorPermission.ServiceTrustRevision = new(reply.TrustRevision + 1)
				case "permission expiry":
					reply.VisitorPermission.ExpiresAt = reply.Pair.ObservedAt
				case "permission extension":
					reply.VisitorPermission.ExpiresAt = reply.Pair.ExpiresAt.Add(time.Second)
				case "installation extension":
					reply.Pair.PublisherPreparedUntil = new(reply.Pair.ExpiresAt.Add(time.Second))
				}
				return reply, err
			}}
			if _, _, err := renewConnectorPair(t.Context(), control, f.device, f.run, "renewal-owner", pair); err == nil {
				t.Fatal("renewal accepted changed or expired authority")
			}
		})
	}
}
