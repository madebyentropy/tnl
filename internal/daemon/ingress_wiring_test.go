package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	"github.com/madebyentropy/tnl/internal/testutil/releasedforwarding"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/proxyproto"
	"github.com/madebyentropy/tnl/internal/transport/streamcopy"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type wiringControl struct {
	ingress.ControlClient
	mu            sync.Mutex
	lease         ingressv1.IngressLease
	admission     ingressv1.PublicServiceVisitorAdmission
	visitors      map[string]bool
	admitted      int
	promoted      int
	closed        int
	promotedReady chan struct{}
	renewed       chan struct{}
	renewedOnce   sync.Once
	load          func() int64
	pendingLoad   int64
	promotedLoad  int64
}

func (c *wiringControl) RequestHTTPActivation(context.Context, string, ingressv1.HTTPActivationRequest) (bool, error) {
	return false, ingress.ErrServiceAdmission
}

func (c *wiringControl) ReadIngressServices(_ context.Context, id string, lease ingressv1.IngressLeaseIdentity) (ingressv1.IngressServices, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if !c.currentLease(id, lease.IngressRunId, lease.IngressLeaseRevision) {
		return ingressv1.IngressServices{}, ingress.ErrServiceAdmission
	}
	until := now.Add(visitortoken.PolicyLifetime)
	a, key, err := visitortoken.IssueVisitorSourceAuthority([32]byte{1}, tunnelv1.VisitorSourceAuthority{
		ServiceID: c.admission.ServiceId, ServiceRunID: c.admission.ServiceRunId, RunNumber: uint64(c.admission.RunNumber), EndpointRevision: 1,
		IngressID: id, IngressRunID: lease.IngressRunId, IngressLeaseRevision: uint64(lease.IngressLeaseRevision),
		VisitorPolicyRevision: 1, ValidUntil: until.Unix(),
	}, now)
	if err != nil {
		return ingressv1.IngressServices{}, err
	}
	authority, err := a.MarshalBinary()
	if err != nil {
		return ingressv1.IngressServices{}, err
	}
	return ingressv1.IngressServices{ObservedAt: now, ValidUntil: until, Runs: []ingressv1.IngressServiceRun{{
		ServiceId: c.admission.ServiceId, ServiceRunId: c.admission.ServiceRunId, RunNumber: c.admission.RunNumber, EndpointRevision: 1,
		Protocol: controlv1.ServiceProtocolHTTP, Hostname: "pool.example", Port: 443, ValidUntil: until,
		ConnectedRelays: c.admission.ConnectedRelays, Traffic: c.admission.Traffic, SourceAuthority: authority, SourceKey: key[:],
	}}}, nil
}

func (c *wiringControl) RegisterIngress(_ context.Context, r ingressv1.IngressRegistration) (ingressv1.IngressLease, error) {
	now := time.Now()
	l := ingressv1.IngressLease{IngressId: r.IngressId, IngressRunId: r.IngressRunId, IngressLeaseRevision: 1, ProtocolVersion: r.ProtocolVersion,
		Region:             r.Region,
		ConnectionCapacity: r.ConnectionCapacity, RegisteredAt: now, RenewedAt: now, ServingUntil: now.Add(time.Hour)}
	c.mu.Lock()
	c.lease = l
	c.mu.Unlock()
	return l, nil
}
func (c *wiringControl) DrainIngress(_ context.Context, _ ingressv1.IngressID, r ingressv1.IngressDrainRequest) (ingressv1.IngressLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.lease
	l.Draining, l.DrainDeadline = true, &r.Deadline
	return l, nil
}
func (c *wiringControl) RenewIngress(_ context.Context, _ ingressv1.IngressID, r ingressv1.IngressRenewal) (ingressv1.IngressLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lease.ReportedConnections = r.ReportedConnections
	c.renewedOnce.Do(func() { close(c.renewed) })
	return c.lease, nil
}
func (c *wiringControl) IngestServiceObservations(_ context.Context, _ controlstate.IngressLeaseIdentity, batch serviceaudit.Batch) (controlstate.ServiceObservationResult, error) {
	return controlstate.ServiceObservationResult{Accepted: len(batch.Events)}, nil
}

func (c *wiringControl) AdmitPublicServiceVisitor(context.Context, string, ingressv1.PublicServiceVisitorClaim) (ingressv1.PublicServiceVisitorAdmission, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.admitted++
	return ingressv1.PublicServiceVisitorAdmission{}, errors.New("HTTP wiring called native control admission")
}
func (c *wiringControl) PublicServiceVisitorStatus(_ context.Context, id string, lookup ingressv1.PublicServiceVisitorLookup) (ingressv1.PublicServiceVisitorStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	promoted, found := c.visitors[lookup.VisitorConnectionId]
	if !found || !c.currentLease(id, lookup.IngressRunId, lookup.IngressLeaseRevision) {
		return ingressv1.PublicServiceVisitorStatus{}, ingress.ErrServiceAdmission
	}
	state := ingressv1.PublicServiceVisitorAuthenticated
	if promoted {
		state = ingressv1.PublicServiceVisitorAllowed
	}
	return ingressv1.PublicServiceVisitorStatus{State: state, ValidUntil: c.admission.ExpiresAt}, nil
}
func (c *wiringControl) PromotePublicServiceVisitor(_ context.Context, id string, lookup ingressv1.PublicServiceVisitorLookup) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	promoted, found := c.visitors[lookup.VisitorConnectionId]
	if !found || !c.currentLease(id, lookup.IngressRunId, lookup.IngressLeaseRevision) {
		return ingress.ErrServiceAdmission
	}
	if !promoted {
		if c.load != nil {
			c.promotedLoad = c.load()
		}
		c.visitors[lookup.VisitorConnectionId] = true
		c.promoted++
		if c.promotedReady != nil && c.promoted == 1 {
			close(c.promotedReady)
		}
	}
	return nil
}
func (c *wiringControl) ClosePublicServiceVisitor(_ context.Context, id string, lookup ingressv1.PublicServiceVisitorLookup) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id != c.lease.IngressId || lookup.IngressRunId != c.lease.IngressRunId || lookup.IngressLeaseRevision != c.lease.IngressLeaseRevision {
		return ingress.ErrServiceAdmission
	}
	if _, found := c.visitors[lookup.VisitorConnectionId]; found {
		delete(c.visitors, lookup.VisitorConnectionId)
		c.closed++
	}
	return nil
}

func (c *wiringControl) ClosedServiceRuns(_ context.Context, id string, lookup ingressv1.ServiceRunClosureLookup) (ingressv1.ServiceRunClosures, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentLease(id, lookup.IngressRunId, lookup.IngressLeaseRevision) {
		return ingressv1.ServiceRunClosures{}, ingress.ErrServiceAdmission
	}
	return ingressv1.ServiceRunClosures{Closed: []ingressv1.ServiceRunReference{}}, nil
}

// currentLease requires the caller to hold mu.
func (c *wiringControl) currentLease(id, run string, revision int64) bool {
	return id == c.lease.IngressId && run == c.lease.IngressRunId && revision == c.lease.IngressLeaseRevision &&
		c.lease.ServingUntil.After(time.Now()) && !c.lease.Draining
}

// reproduce a first attempt that ran out of time during capability negotiation.
// pass the expired deadline to the real forwarder only for the ordinary opening.
type wiringPrimaryDeadline struct {
	ingress.ServiceForwarder
	attempts eventRecorder[tunnelv1.ServiceForwardingHeader]
}

func (f *wiringPrimaryDeadline) OpenService(ctx context.Context, relay ingressv1.ServiceRelay, header tunnelv1.ServiceForwardingHeader, reserve func(context.Context) error) (net.Conn, error) {
	if header.Peer == nil {
		f.attempts.append(header)
		if relay.ConnectionSlot == 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, time.Time{})
			defer cancel()
		}
	}
	return f.ServiceForwarder.OpenService(ctx, relay, header, reserve)
}

func TestProductionIngressPoolForwardingAndNoReplay(t *testing.T) {
	for _, test := range []struct {
		name          string
		expirePrimary bool
		fail          bool
	}{
		{name: "committed_failure=false"},
		{name: "committed_failure=true", fail: true},
		{name: "primary_deadline_before_commit", expirePrimary: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			primary := tunnelv1.ServicePublisherConnectionRef{
				ServiceID: wiringServiceID(t, opaqueid.ServicePrefix), ServiceRunID: wiringServiceID(t, opaqueid.ServiceRunPrefix), RunNumber: 2,
				PublisherConnectionID: wiringServiceID(t, opaqueid.PublisherConnectionPrefix), ConnectionAssignmentRevision: 1, RelayServiceID: "relay",
			}
			alternate := primary
			alternate.PublisherConnectionID, alternate.ConnectionSlot, alternate.RelayServiceID = wiringServiceID(t, opaqueid.PublisherConnectionPrefix), 1, "alternate-relay"
			refs := [2]tunnelv1.ServicePublisherConnectionRef{primary, alternate}
			control := &wiringControl{renewed: make(chan struct{}), promotedReady: make(chan struct{})}
			ca := newTestCertificateAuthority(t)
			material := ca.issue(t, "pool.example")
			certificate, err := tls.X509KeyPair(material.certificatePEM, material.privateKeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			secure := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
			var workers sync.WaitGroup
			var streams atomic.Int32
			var probes [2]atomic.Int32
			forwarded := make(chan tunnelv1.ServiceForwardingHeader, 4)
			publisherResult := make(chan error, 4)
			stopFixture := sync.OnceFunc(func() { cancel(); workers.Wait() })
			t.Cleanup(stopFixture)
			setup, stopSetup := context.WithTimeout(ctx, 5*time.Second)
			defer stopSetup()
			var relays []ingressv1.ServiceRelay
			// either assignment can carry the visitor if the first opening expires
			// during capability negotiation. each has its own publisher connection.
			for slot, ref := range refs {
				relay, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				context.AfterFunc(ctx, func() { _ = relay.Close() })
				selected := ingressv1.ServiceRelay{
					PublisherConnectionId: ref.PublisherConnectionID, ConnectionSlot: slot, ConnectionAssignmentRevision: int64(ref.ConnectionAssignmentRevision),
					RelayServiceId: ref.RelayServiceID, RelayId: ref.RelayServiceID, RelayRunId: wiringServiceID(t, opaqueid.RelayRunPrefix), RelayLeaseRevision: 1,
					ServingUntil: time.Now().Add(time.Hour), InternalRelayAddress: relay.Addr().String(), TlsServerName: "pool.example",
				}
				relays = append(relays, selected)
				var relayPublisher atomic.Pointer[tunnel.Session]
				registered := make(chan *tunnel.Session, 1)
				forward := func(incoming *tunnel.IncomingServiceForwardingStream) {
					defer incoming.Stream().Close()
					header := incoming.Header
					if header.Validate() != nil || tunnel.ServiceForwardingRef(header) != ref || header.RelayID != selected.RelayId || header.RelayRunID != selected.RelayRunId ||
						header.PublicService == nil || header.PublicService.DestinationPort != 443 || header.SourceIP != "192.0.2.44" {
						t.Error("ingress changed the control-selected service run or forwarding identity", header)
						return
					}
					control.mu.Lock()
					current := control.currentLease(header.PublicService.IngressID, header.PublicService.IngressRunID, int64(header.PublicService.IngressLeaseRevision))
					control.mu.Unlock()
					if !current {
						t.Error("service forwarding lost the current ingress lease")
						return
					}
					streams.Add(1)
					forwarded <- header
					forwardWiringServiceVisitor(t, ctx, control, relayPublisher.Load(), incoming)
				}
				serve := func(conn net.Conn) {
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
					defer stop()
					mux, err := muxsession.AcceptWebSocket(ctx, conn, secure, muxsession.WebSocketConfig{})
					if err != nil {
						return
					}
					// select the forwarding decoder after the shared role handshake;
					// publisher capacity requests retain their own stream reader.
					roleTransport := &struct{ muxsession.Session }{Session: mux}
					session, hello, err := tunnel.Accept(ctx, roleTransport, func(_ context.Context, h tunnelv1.Message) error {
						switch h.Role {
						case tunnelv1.Ingress:
							if h.Credential == "0123456789abcdef0123456789abcdef" && h.ServiceConnection == nil {
								return nil
							}
						case tunnelv1.Publisher:
							if h.Credential == "service-publisher-credential" && h.ServiceConnection != nil && *h.ServiceConnection == ref {
								return nil
							}
						}
						return fmt.Errorf("unexpected service fixture authentication")
					})
					if err != nil {
						_ = mux.Close()
						return
					}
					defer session.Close()
					if hello.Role == tunnelv1.Publisher {
						registered <- session
						_ = session.ServeServiceCapacity(ctx)
						return
					}
					// this participant uses the released ordinary-only decoder, which
					// explicitly rejects the probe before any carrier or visitor bytes.
					released := &releasedforwarding.Session{Session: mux}
					roleTransport.Session = released
					defer func() { probes[slot].Add(released.Probes.Load()) }()
					for {
						incoming, err := session.AcceptServiceForwardingStream(ctx)
						if err != nil {
							return
						}
						if incoming.Header.Peer != nil {
							t.Error("released forwarding decoder admitted a shared carrier")
							_ = incoming.Stream().Close()
							return
						}
						workers.Go(func() { forward(incoming) })
					}
				}
				workers.Go(func() {
					for {
						conn, err := relay.Accept()
						if err != nil {
							return
						}
						workers.Go(func() { serve(conn) })
					}
				})
				transport, err := (muxsession.WebSocketConnector{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.roots}}).Connect(setup, muxsession.Endpoint{Address: relay.Addr().String(), ServerName: "pool.example"})
				if err != nil {
					t.Fatal(err)
				}
				publisher, err := tunnel.Dial(setup, transport, tunnelv1.Message{
					Type: tunnelv1.Hello, ProtocolVersion: tunnelv1.Version, Role: tunnelv1.Publisher,
					Credential: "service-publisher-credential", ServiceConnection: &ref,
				})
				if err != nil {
					_ = transport.Close()
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = publisher.Close() })
				relayPublisher.Store(wiringServiceAwait(t, registered))
				workers.Go(func() {
					for {
						incoming, err := publisher.AcceptServiceForwardingStream(ctx)
						if err != nil {
							return
						}
						workers.Go(func() {
							publisherResult <- serveWiringServiceVisitor(ctx, incoming, secure, ref, test.fail)
						})
					}
				})
			}
			now := time.Now()
			// control supplies the selected run; the daemon only forwards its admission.
			control.admission = ingressv1.PublicServiceVisitorAdmission{
				ServiceId: primary.ServiceID, ServiceRunId: primary.ServiceRunID, RunNumber: int64(primary.RunNumber),
				ExpiresAt: now.Add(time.Minute), ConnectedRelays: relays,
			}
			limits := trafficlimits.Default()
			control.admission.Traffic = ingressv1.IngressTrafficLimits{Connections: limits.Connections, Rate: limits.Rate, RatePerNs: int64(limits.Period()),
				Burst: limits.Burst, UploadBytes: limits.UploadBytes, DownloadBytes: limits.DownloadBytes}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			reports := &eventRecorder[operationalReport]{}
			d := &daemon{ctx: ctx, cancel: cancel, relayClientTLS: &tls.Config{RootCAs: ca.roots}, componentDone: make(chan error, 1),
				observeOperationalReport: reports.append}
			metrics := observability.New("ingress")
			t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })
			settings := ingressSettingsFrom(daemonconfig.Config{
				VisitorConnectionLimit: 16, LeaseRenewalInterval: time.Millisecond, ControlRetryInterval: time.Millisecond, IngressPoolID: "ingress-a",
				RequireProxyHeader: true, IngressTrustedProxies: []string{"127.0.0.1/32"},
			})
			var deadline wiringPrimaryDeadline
			if err := d.startIngressRuntime(ctx, settings, metrics, ingressRuntimeConfig{
				client: control, ingressID: "ingress", listener: listener, clusterSecret: "0123456789abcdef0123456789abcdef",
				configure: func(config *ingress.Config) {
					if test.expirePrimary {
						deadline.ServiceForwarder = config.Forwarder
						config.Forwarder = &deadline
					}
				},
				configureForwarder: func(config *ingress.ForwarderConfig) {
					// the fixture only serves WSS. don't spend the first relay's
					// opening budget waiting for QUIC on both capability probes.
					config.QUIC = muxsession.DisabledConnector{}
				},
			}); err != nil {
				_ = listener.Close()
				t.Fatal(err)
			}
			stopDaemon := sync.OnceValue(func() error { return d.shutdown(time.Second) })
			t.Cleanup(func() {
				if err := stopDaemon(); err != nil {
					t.Error(err)
				}
			})
			wiringServiceAwait(t, control.renewed)
			control.mu.Lock()
			control.load = d.ingresses[0].load
			control.mu.Unlock()
			privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
				return !d.ingresses[0].server.RoutingObservedAt().Before(now), nil
			})
			if got := d.ingresses[0].load(); got != 0 {
				t.Fatal("idle ingress reported physical visitors", got)
			}
			if !d.ingresses[0].controller.Ready(time.Now()) {
				t.Fatal("production controller not ready after renewing its lease")
			}
			httpTransport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.roots}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != "pool.example:443" {
					return nil, fmt.Errorf("unexpected service destination %q", address)
				}
				connection, err := (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
				if err != nil {
					return nil, err
				}
				metadata, err := proxyproto.Encode(proxyproto.Header{
					Source: netip.MustParseAddrPort("192.0.2.44:42000"), Destination: netip.MustParseAddrPort("203.0.113.8:443"),
				})
				if err == nil {
					_, err = io.Copy(connection, bytes.NewReader(metadata))
				}
				if err != nil {
					_ = connection.Close()
					return nil, err
				}
				return connection, nil
			}}
			defer httpTransport.CloseIdleConnections()
			client := &http.Client{Transport: httpTransport, Timeout: 2 * time.Second}
			response, err := client.Get("https://pool.example/")
			if test.fail {
				if err == nil {
					_ = response.Body.Close()
					t.Fatal("committed failure unexpectedly succeeded")
				}
			} else {
				if err != nil {
					t.Fatalf("production ingress did not forward the control-selected service run: %v; publisher: %v", err, wiringServiceAwait(t, publisherResult))
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || response.StatusCode != 200 || string(body) != "pong" {
					t.Fatalf("forwarded response %q %v", body, err)
				}
			}
			if err := wiringServiceAwait(t, publisherResult); err != nil {
				t.Fatal("publisher service stream", err)
			}
			header := wiringServiceAwait(t, forwarded)
			if tunnel.ServiceForwardingRef(header) != refs[header.ConnectionSlot] || header.ServiceRunID != primary.ServiceRunID || header.RunNumber != 2 {
				t.Fatal("forwarded another service run", header)
			}
			if err := stopDaemon(); err != nil {
				t.Fatal(err)
			}
			if test.fail {
				recorded, err := reports.snapshot()
				if err != nil || len(recorded) != 1 {
					t.Fatal("actual daemon callback lost or duplicated its committed-failure report", len(recorded), err)
				}
				report := recorded[0]
				if report.operation != "serve ingress connection" || report.reason != failure.ServerIngressFailed ||
					report.service != header.ServiceID || report.run != header.ServiceRunID ||
					report.number != header.RunNumber || report.visitor != header.VisitorConnectionID ||
					(report.phase != "opening" && report.phase != "copy") || len(report.operationResult.nodes) == 0 {
					t.Fatalf("actual daemon callback lost the exact selected visitor's report scope: %+v", report)
				}
			}
			stopFixture()
			if test.expirePrimary {
				attempts, err := deadline.attempts.snapshot()
				if err != nil || len(attempts) != 2 || tunnel.ServiceForwardingRef(attempts[0]) != primary || tunnel.ServiceForwardingRef(attempts[1]) != alternate ||
					attempts[0].VisitorConnectionID != header.VisitorConnectionID || attempts[1].VisitorConnectionID != header.VisitorConnectionID || tunnel.ServiceForwardingRef(header) != alternate {
					t.Fatalf("expected one visitor to retry from the primary to the alternate: attempts=%v forwarded=%v err=%v", attempts, header, err)
				}
			}
			if count := streams.Load(); count != 1 {
				t.Fatalf("forwarded streams=%d; want one with no replay", count)
			}
			// fallback can start a second capability check after the first
			// unsupported peer is retired. each check must probe both relays.
			first, second := probes[0].Load(), probes[1].Load()
			if first != second || first < 1 || first > 1+int32(header.ConnectionSlot) {
				t.Fatalf("capability probes=%d,%d; want both relays probed once per setup", first, second)
			}
			control.mu.Lock()
			admitted, promoted, closed, retained := control.admitted, control.promoted, control.closed, len(control.visitors)
			pendingLoad, promotedLoad := control.pendingLoad, control.promotedLoad
			control.mu.Unlock()
			if admitted != 0 || closed != 0 || retained != 0 || !test.fail && promoted != 1 || test.fail && promoted != 0 {
				t.Fatalf("service admission did not finish exactly once: admitted=%d promoted=%d closed=%d retained=%d", admitted, promoted, closed, retained)
			}
			if !test.fail && (pendingLoad != 1 || promotedLoad != 1) || d.ingresses[0].load() != 0 {
				t.Fatalf("physical visitor counted more than once: pending=%d promoted=%d closed=%d", pendingLoad, promotedLoad, d.ingresses[0].load())
			}
			if len(forwarded) != 0 || len(publisherResult) != 0 {
				t.Fatal("committed service stream was replayed")
			}
		})
	}
}

func wiringServiceID(t *testing.T, prefix string) string {
	t.Helper()
	id, err := opaqueid.New(prefix)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func wiringServiceAwait[T any](t *testing.T, values <-chan T) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("service wiring did not reach the expected lifecycle boundary")
		var zero T
		return zero
	}
}

func forwardWiringServiceVisitor(t *testing.T, ctx context.Context, control *wiringControl, publisher *tunnel.Session, incoming *tunnel.IncomingServiceForwardingStream) {
	unregister, err := publisher.RegisterServiceCapacity(ctx, incoming.Header, func(call context.Context) error {
		control.mu.Lock()
		control.pendingLoad = control.load()
		control.mu.Unlock()
		if err := incoming.RequestCapacity(call); err != nil {
			return err
		}
		control.mu.Lock()
		control.promoted++
		control.promotedLoad = control.load()
		if control.promoted == 1 {
			close(control.promotedReady)
		}
		control.mu.Unlock()
		return nil
	})
	if err != nil {
		t.Error("register publisher capacity", err)
		return
	}
	defer unregister()
	upstream, err := publisher.OpenServiceForwardingStream(ctx, incoming.Header)
	if err != nil {
		t.Error("open publisher service stream", err)
		return
	}
	defer upstream.Close()
	if incoming.Accept() != nil {
		return
	}
	_, _ = streamcopy.Copy(incoming.Stream(), upstream)
}

func serveWiringServiceVisitor(ctx context.Context, incoming *tunnel.IncomingServiceForwardingStream, secure *tls.Config, ref tunnelv1.ServicePublisherConnectionRef, fail bool) error {
	defer incoming.Stream().Close()
	if err := incoming.Stream().SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if incoming.Header.Validate() != nil || tunnel.ServiceForwardingRef(incoming.Header) != ref {
		return fmt.Errorf("publisher received another service run")
	}
	if err := incoming.Accept(); err != nil {
		return err
	}
	metadata, remaining, err := proxyproto.Decode(incoming.Stream())
	if err != nil {
		return err
	}
	if metadata.Source != netip.MustParseAddrPort("192.0.2.44:42000") || metadata.Destination != netip.MustParseAddrPort("203.0.113.8:443") {
		return fmt.Errorf("service forwarding changed trusted PROXY metadata")
	}
	proof, err := tunnelv1.ReadVisitorSourceProof([]byte(metadata.VisitorSourceProof))
	if err != nil {
		return err
	}
	if err := visitortoken.VerifyVisitorSource([32]byte{1}, proof, tunnelv1.VisitorSourceBinding{
		ServiceID: ref.ServiceID, ServiceRunID: ref.ServiceRunID, RunNumber: ref.RunNumber,
		VisitorConnectionID: incoming.Header.VisitorConnectionID, Source: metadata.Source, Destination: metadata.Destination,
	}, 1, time.Now()); err != nil {
		return err
	}
	if fail {
		var committed [1]byte
		_, err := io.ReadFull(remaining, committed[:])
		return err
	}
	visitor := tls.Server(&wiringReaderConn{Conn: incoming.Stream(), reader: remaining}, secure)
	defer visitor.Close()
	if err := visitor.HandshakeContext(ctx); err != nil {
		return err
	}
	if visitor.ConnectionState().ServerName != "pool.example" {
		return fmt.Errorf("publisher received another TLS hostname")
	}
	request, err := http.ReadRequest(bufio.NewReader(visitor))
	if err != nil {
		return err
	}
	defer request.Body.Close()
	if request.Host != "pool.example" || request.Method != http.MethodGet || request.URL.String() != "/" {
		return fmt.Errorf("publisher received another HTTP request")
	}
	capacity, cancel := context.WithDeadline(ctx, incoming.Header.ExpiresAt)
	defer cancel()
	if err := incoming.RequestCapacity(capacity); err != nil {
		return err
	}
	_, err = io.WriteString(visitor, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
	return err
}

type wiringReaderConn struct {
	net.Conn
	reader io.Reader
}

func (c *wiringReaderConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
