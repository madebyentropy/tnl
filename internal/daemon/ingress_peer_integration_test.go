package daemon

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/ingress"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// public visitors use ingress admission and visitor TLS, never connector
// permission streams. only UDP fault gates and fixture trust differ from serving.
func ingressPeerFixture(t *testing.T, mode pathselection.Mode, protocol controlv1.ServiceProtocol, target string, configure ...func(*privateSeparatedFixture)) (*privateSeparatedFixture, controlv1.Service, *ingressRuntime, [2]*connectorDirectPacketConn, [2]*connectorDirectObservation) {
	t.Helper()
	f := newConnectorDirectFixture(t)
	for _, configure := range configure {
		configure(f)
	}
	sockets, packets := connectorDirectSockets(t, f, nil)
	packets[0].blockDirect.Store(true)
	observations := connectorDirectObservations(t)
	options := connectorDirectOptions(observations)
	if f.publisherTCPOnly {
		options[0].DisableDirect, options[1].DisableDirect = true, true
	}
	key, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	configuration := &controlv1.ProjectServiceConfiguration{Protocol: &protocol, Target: target, Public: new(true)}
	if protocol == controlv1.ServiceProtocolHTTP {
		access := controlv1.Anonymous
		configuration.Http = &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &access}}
	}
	service, err := f.identity.routes.CreateService(t.Context(), f.identity.teamID, "ingress-peer", key, controlv1.ServiceMetadata{Protocol: protocol}, configuration)
	if err != nil {
		t.Fatal(err)
	}
	process := startSeparatedPrivateIngressRuntime(t, f, 0, nil, false, func(config *ingress.ForwarderConfig) {
		config.PeerSocket, config.PeerConnectivity, config.PathSelection = sockets[0], options[0], mode
		if f.publisherTCPOnly {
			config.QUIC = privateDisabledConnector()
		}
		if f.configurePeerForwarder != nil {
			f.configurePeerForwarder(config)
		}
	})
	startConnectorDirectPublisher(t, f, service, target, sockets[1], options[1], mode)
	return f, service, process.ingresses[0], packets, observations
}

func recoverIngressPeerUDP(t *testing.T, packets [2]*connectorDirectPacketConn, observations [2]*connectorDirectObservation) {
	t.Helper()
	// wait for a fresh ICE attempt rather than demanding that auto select a
	// recovered direct path whose quality may be comparable to its relay.
	privateWait(t, 15*time.Second, func(context.Context) (bool, error) {
		return observations[0].count(peer.ConnectivityChecking) >= 2 && observations[1].count(peer.ConnectivityChecking) >= 2, nil
	})
	packets[0].blockDirect.Store(false)
	privateWait(t, 25*time.Second, func(context.Context) (bool, error) {
		for _, observation := range observations {
			observation.mu.Lock()
			recovered := observation.succeeded >= 2
			observation.mu.Unlock()
			if !recovered {
				return false, nil
			}
		}
		return true, nil
	})
}

func TestIntegrationIngressPeerIdleCloseReleasesPublisherCapacity(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	target := newPublicUpgradeTarget(t)
	f, service, runtime, packets, observations := ingressPeerFixture(t, pathselection.PreferDirect, controlv1.ServiceProtocolHTTP, target.address(), func(f *privateSeparatedFixture) {
		f.publisherIngressPeers = 1
	})
	packets[0].blockDirect.Store(false)
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	for index, path := range []string{"/0", "/1"} {
		visitor, err := openPublicUpgrade(t.Context(), dial, f.visitorRoots, service.Endpoint.Hostname, path)
		if err != nil {
			t.Fatal("open with one publisher peer slot", path, err)
		}
		defer visitor.connection.Close()
		if index == 0 {
			waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
		}
		if err := visitor.echo(path + "\n"); err != nil {
			t.Fatal(err)
		}
		_ = visitor.connection.Close()
		if index == 0 {
			// ingress retires after ten idle seconds. the publisher must
			// release the slot before its much longer QUIC idle timeout.
			privateWait(t, 15*time.Second, func(context.Context) (bool, error) {
				return runtime.forwarder.PeerSnapshot().Peers == 0 && observations[1].state() == peer.ConnectivityRelay, nil
			})
		}
	}
	if target.requests.Load() != 2 {
		t.Fatal("unexpected number of upgrade requests", target.requests.Load())
	}
}

func TestIntegrationIngressPeerRetainsHTTPUpgrade(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	for _, mode := range []pathselection.Mode{"", pathselection.PreferDirect} {
		name := string(mode)
		if name == "" {
			name = "default-auto"
		}
		t.Run(name, func(t *testing.T) {
			target := newPublicUpgradeTarget(t)
			f, service, runtime, packets, observations := ingressPeerFixture(t, mode, controlv1.ServiceProtocolHTTP, target.address())
			server := runtime.server
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			visitor, err := openPublicUpgrade(ctx, workloadPublicEndpointDialer(t, server, 443), f.visitorRoots, service.Endpoint.Hostname, "/0")
			if err != nil {
				t.Fatal(err)
			}
			defer visitor.connection.Close()
			check := func(message string) {
				t.Helper()
				if err := visitor.echo(message); err != nil {
					t.Fatal(err)
				}
			}
			check("relay\n")
			packets[0].blockDirect.Store(false)
			waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
			before := packets[0].directDataSent.Load()
			check("direct\n")
			if packets[0].directDataSent.Load() <= before || packets[1].directDataRead.Load() == 0 {
				t.Fatal("upgrade did not carry application packets over direct UDP")
			}
			packets[0].blockDirect.Store(true)
			check("fallback without reconnect\n")
			waitConnectorDirectState(t, observations, peer.ConnectivityRelay)
			check("still the original upgrade\n")
			recoverIngressPeerUDP(t, packets, observations)
			check("same upgrade after UDP recovers\n")
			if target.requests.Load() != 1 {
				t.Fatal("path switching reopened or replayed the HTTP upgrade", target.requests.Load())
			}
			_ = visitor.connection.Close()
			target.requireClosed(t, 1, time.Now().Add(5*time.Second), time.Time{})
		})
	}
}

func TestIntegrationIngressPeerRetainsPostgresTransaction(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	for _, mode := range []pathselection.Mode{"", pathselection.PreferDirect} {
		name := string(mode)
		if name == "" {
			name = "default-auto"
		}
		t.Run(name, func(t *testing.T) {
			// use a separate disposable database as an ordinary application target.
			// its credentials never enter signaling, packet observations, or logs.
			targetConfig, err := pgx.ParseConfig(testutil.NewDisposablePostgresDatabaseURL(t, "ingress-peer-target"))
			if err != nil {
				t.Fatal(err)
			}
			target := net.JoinHostPort(targetConfig.Host, strconv.Itoa(int(targetConfig.Port)))
			f, service, runtime, packets, observations := ingressPeerFixture(t, mode, controlv1.Tcp, target)
			server := runtime.server
			identity, err := f.identity.authority.IdentityContext(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			control, err := connectorstream.NewControl(f.identity.routes, f.identity.state, identity.Identity.Id)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := control.ConnectorSigner(t.Context(), identity.Identity.Id)
			if err != nil {
				t.Fatal(err)
			}
			certificate := issueServiceClientCertificate(t, f, service.Id, signer.Subject.DeviceID)
			dial := workloadPublicEndpointDialer(t, server, service.Endpoint.Port)
			targetConfig.TLSConfig, targetConfig.Fallbacks = nil, nil
			targetConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				raw, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				visitor := tls.Client(raw, &tls.Config{RootCAs: f.visitorRoots.RootCAs, ServerName: service.Endpoint.Hostname, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}})
				if err := visitor.HandshakeContext(ctx); err != nil {
					_ = visitor.Close()
					return nil, err
				}
				return visitor, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			connection, err := pgx.ConnectConfig(ctx, targetConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close(context.Background())
			probe := newPostgresContinuityProbe(t, ctx, connection)
			check := func() { t.Helper(); probe.check(t, ctx) }
			check()
			packets[0].blockDirect.Store(false)
			waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
			check()
			if packets[0].directDataSent.Load() == 0 || packets[1].directDataRead.Load() == 0 {
				t.Fatal("public PostgreSQL did not use direct UDP")
			}
			packets[0].blockDirect.Store(true)
			check()
			waitConnectorDirectState(t, observations, peer.ConnectivityRelay)
			check()
			recoverIngressPeerUDP(t, packets, observations)
			check()
			probe.commit(t, ctx)
			if mode == pathselection.PreferDirect {
				waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
			}
			if err := f.identity.routes.RevokeVisitorDevice(ctx, signer.Subject.DeviceID); err != nil {
				t.Fatal(err)
			}
			revoked, stop := context.WithTimeout(ctx, 8*time.Second)
			defer stop()
			for {
				_, err := connection.PgConn().ReceiveMessage(revoked)
				if err != nil {
					if revoked.Err() != nil {
						t.Fatal("revoked public peer retained its PostgreSQL connection", err)
					}
					if !connection.PgConn().IsClosed() {
						t.Fatal("revocation ended the receive without closing the original PostgreSQL connection", err)
					}
					break
				}
			}
		})
	}
}
