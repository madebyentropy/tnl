package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationIngressPeerShares96WSSVisitorsAcrossRelayRepair(t *testing.T) {
	testIngressSharedPeerRecovery(t, 96, "")
}

func TestIntegrationIngressPeerRestoresLastWSSCarrier(t *testing.T) {
	testIngressSharedPeerRecovery(t, 2, "connections")
}

func TestIntegrationIngressPeerRetainsVisitorsAcrossBothRelayRestarts(t *testing.T) {
	testIngressSharedPeerRecovery(t, 2, "processes")
}

func TestIntegrationIngressPeerDirectSurvivesBothRelayLoss(t *testing.T) {
	for _, ending := range []string{"direct", "revoked"} {
		t.Run(ending, func(t *testing.T) { testIngressSharedPeerRecovery(t, 2, ending) })
	}
}

func testIngressSharedPeerRecovery(t *testing.T, count int, fault string) {
	t.Helper()
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	var requests atomic.Int32
	var targetsClosed atomic.Int32
	var revoked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		connection, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer connection.Close()
		defer targetsClosed.Add(1)
		_, _ = io.WriteString(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if buffer.Flush() != nil {
			return
		}
		_, _ = io.Copy(connection, buffer)
	}))
	defer target.Close()
	claimed := make(chan *publisherservice.Claimed, 8)
	var carrierFaults *ingressPeerCarrierFaults
	direct := fault == "direct" || fault == "revoked"
	mode := pathselection.Auto
	if direct {
		mode = pathselection.PreferDirect
	}
	f, service, runtime, packets, observations := ingressPeerFixture(t, mode, controlv1.ServiceProtocolHTTP, strings.TrimPrefix(target.URL, "http://"), func(f *privateSeparatedFixture) {
		f.publisherTCPOnly = !direct
		f.publisherConnections = claimed
		if fault == "revoked" {
			f.publisherExitCheck = func(err error) { checkIngressPeerRevokedPublisherExit(t, revoked.Load(), err) }
		}
		if fault == "connections" {
			carrierFaults = newIngressPeerCarrierFaults(t, f)
		}
	})
	for range 2 {
		select {
		case connection := <-claimed:
			if !direct && connection.Transport() != tunnel.TransportWSS {
				t.Fatal("publisher did not use real WSS")
			}
		case <-time.After(time.Second):
			t.Fatal("missing publisher transport observation")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	type visitor struct {
		connection *tls.Conn
		reader     *bufio.Reader
	}
	visitors := make([]visitor, count)
	defer func() {
		for _, v := range visitors {
			if v.connection != nil {
				_ = v.connection.Close()
			}
		}
	}()
	results := make(chan error, count)
	var workers sync.WaitGroup
	dial := workloadPublicEndpointDialer(t, runtime.server, 443)
	open := func(index int) error {
		raw, err := dial(ctx, "tcp", net.JoinHostPort(service.Endpoint.Hostname, "443"))
		if err != nil {
			return err
		}
		connection := tls.Client(raw, &tls.Config{RootCAs: f.visitorRoots.RootCAs, ServerName: service.Endpoint.Hostname, MinVersion: tls.VersionTLS13})
		_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
		_, err = fmt.Fprintf(connection, "GET /%d HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", index, service.Endpoint.Hostname)
		reader := bufio.NewReader(connection)
		if err == nil {
			var response *http.Response
			response, err = http.ReadResponse(reader, nil)
			if err == nil && response.StatusCode != http.StatusSwitchingProtocols {
				body, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
				err = fmt.Errorf("visitor %d: status %d code=%s body=%q", index, response.StatusCode, response.Header.Get("Tnl-Error-Code"), body)
			}
		}
		if err != nil {
			_ = connection.Close()
			return err
		}
		visitors[index] = visitor{connection, reader}
		return nil
	}
	for index := range count {
		workers.Go(func() { results <- open(index) })
	}
	workers.Wait()
	for range count {
		if err := <-results; err != nil {
			t.Fatal("shared public startup", err)
		}
	}
	privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
		snapshot := runtime.forwarder.PeerSnapshot()
		return snapshot.Peers == 1 && snapshot.Visitors == int64(count) && snapshot.HealthyCarriers == 2, nil
	})
	active, expectedRequests := count, int32(count)
	check := func(phase string) {
		t.Helper()
		for index, v := range visitors {
			if v.connection == nil {
				continue
			}
			_ = v.connection.SetDeadline(time.Now().Add(10 * time.Second))
			message := fmt.Sprintf("%s visitor %d\n", phase, index)
			if _, err := io.WriteString(v.connection, message); err != nil {
				t.Fatal("retained visitor write", index, err)
			}
			response := make([]byte, len(message))
			if _, err := io.ReadFull(v.reader, response); err != nil || string(response) != message {
				t.Fatal("retained visitor response", index, err)
			}
		}
		if got := requests.Load(); got != expectedRequests {
			t.Fatal("carrier repair reopened application requests", got)
		}
		snapshot := runtime.forwarder.PeerSnapshot()
		if snapshot.Peers != 1 || snapshot.Visitors != int64(active) {
			t.Fatal("carrier repair replaced the shared peer", snapshot)
		}
	}
	check("before visitor retirement")
	if direct {
		packets[0].blockDirect.Store(false)
		waitConnectorDirectState(t, observations, peer.ConnectivityDirect)
		check("direct before relay loss")
	}
	if fault != "" {
		var restore [2]func()
		if fault == "connections" {
			carrierFaults.requireAuthority(t, ctx)
			carrierFaults.blockAll(t)
			for slot := range 2 {
				restore[slot] = func() { carrierFaults.restore(slot) }
			}
		} else {
			for slot := range 2 {
				restore[slot] = stopRebindingRelay(t, f, fmt.Sprintf("private-relay-%d", slot))
			}
		}
		lostAt := time.Now()
		privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
			return runtime.forwarder.PeerSnapshot().HealthyCarriers == 0 &&
				runtime.server.RoutingObservedAt().After(lostAt), nil
		})
		if carrierFaults != nil {
			carrierFaults.requireAuthority(t, ctx)
		}
		if direct {
			before := packets[0].directDataSent.Load()
			check("direct with both relay processes absent")
			if packets[0].directDataSent.Load() <= before {
				t.Fatal("both-relay outage did not carry visitor data directly")
			}
			if fault == "revoked" {
				if _, err := f.identity.routes.SetServiceEnabled(ctx, service.Id, false); err != nil {
					t.Fatal(err)
				}
				revoked.Store(true)
				for _, visitor := range visitors {
					_ = visitor.connection.SetReadDeadline(time.Now().Add(8 * time.Second))
					if _, err := visitor.reader.ReadByte(); err == nil {
						t.Fatal("disabled service retained its visitor during relay outage")
					} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
						t.Fatal("disabled service did not close its visitor", err)
					}
				}
				privateWait(t, 5*time.Second, func(context.Context) (bool, error) {
					return targetsClosed.Load() == int32(count), nil
				})
				if requests.Load() != expectedRequests {
					t.Fatal("revocation replayed an application request")
				}
				return
			}
			// force bootstrap activation to work with no remaining delivery path.
			packets[0].blockDirect.Store(true)
		}
		restore[0]()
		privateWait(t, 20*time.Second, func(context.Context) (bool, error) {
			return runtime.forwarder.PeerSnapshot().HealthyCarriers == 1, nil
		})
		check("last carrier restored")
		if carrierFaults != nil {
			carrierFaults.requireAuthority(t, ctx)
		}
		restore[1]()
		privateWait(t, 20*time.Second, func(context.Context) (bool, error) {
			return runtime.forwarder.PeerSnapshot().HealthyCarriers == 2, nil
		})
		check("both carriers restored")
		if carrierFaults != nil {
			carrierFaults.requireAuthority(t, ctx)
		}
		return
	}
	// the first visitor does not own the peer. keep all its siblings, then
	// admit a new visitor while each failed relay is still being repaired.
	for cycle := range 2 {
		for slot := range 2 {
			_ = visitors[0].connection.Close()
			visitors[0] = visitor{}
			active--
			privateWait(t, 10*time.Second, func(context.Context) (bool, error) {
				return runtime.forwarder.PeerSnapshot().Visitors == int64(active), nil
			})
			resume := stopRebindingRelay(t, f, fmt.Sprintf("private-relay-%d", slot))
			check(fmt.Sprintf("cycle %d relay %d lost", cycle, slot))
			if err := open(0); err != nil {
				t.Fatal("new visitor during carrier repair", err)
			}
			active++
			expectedRequests++
			resume()
			privateWait(t, 20*time.Second, func(context.Context) (bool, error) {
				return runtime.forwarder.PeerSnapshot().HealthyCarriers == 2, nil
			})
			check(fmt.Sprintf("cycle %d relay %d repaired", cycle, slot))
		}
	}
}

func TestIntegrationIngressPeerAuthorityExpiresDuringBothRelayOutage(t *testing.T) {
	for _, delivery := range []string{"direct", "no-delivery"} {
		t.Run(delivery, func(t *testing.T) {
			testutil.RequireTestTier(t, testutil.TestTierIntegration)
			authority := new(ingressPeerPinnedAuthority)
			outage := newIngressPeerOutageFixture(t, func(f *privateSeparatedFixture) {
				if err := f.database.ConfigureControlOutageTolerance(20 * time.Second); err != nil {
					t.Fatal(err)
				}
				f.configurePeerForwarder = authority.configure
			})
			until := authority.deadline(t)
			outage.loseRelays(t, delivery == "direct")
			if time.Until(until) < 4*time.Second {
				t.Fatal("startup consumed the authority-expiry observation window")
			}
			if delivery == "direct" {
				outage.echo(t, "direct during outage")
			} else {
				outage.queueUndeliverable(t)
			}
			// these processes share a clock, but the publisher conservatively
			// translates signed control time using its request-start evidence.
			// allow 250 ms for that translation, never a whole renewal interval.
			outage.targets.requireOpenUntil(t, until.Add(-time.Second))
			if delivery == "direct" {
				outage.echo(t, "direct before authority expiry")
			}
			outage.targets.requireOpenUntil(t, until.Add(-250*time.Millisecond))
			outage.targets.requireClosed(t, until.Add(3*time.Second), until.Add(-250*time.Millisecond))
			outage.requireVisitorsClosed(t)
			outage.requireExactRequests(t)
			if delivery == "no-delivery" && outage.targets.messages.Load() != 4 {
				t.Fatal("bytes reached the target with every delivery path absent", outage.targets.messages.Load())
			}
		})
	}
}

func TestIntegrationIngressPeerEndpointPolicyChangesDuringBothRelayOutage(t *testing.T) {
	for _, change := range []string{"endpoint", "policy"} {
		for _, delivery := range []string{"direct", "no-delivery"} {
			t.Run(change+"/"+delivery, func(t *testing.T) {
				testutil.RequireTestTier(t, testutil.TestTierIntegration)
				outage := newIngressPeerOutageFixture(t)
				outage.loseRelays(t, delivery == "direct")
				if delivery == "direct" {
					outage.echo(t, "direct before policy change")
				} else {
					outage.queueUndeliverable(t)
				}
				outage.targets.requireOpen(t)
				declaration, digest, err := outage.f.identity.routes.GetServiceConfiguration(t.Context(), outage.service.Id)
				if err != nil || declaration == nil || declaration.Http == nil || declaration.Http.Access == nil {
					t.Fatal("read current anonymous configuration", err)
				}
				switch change {
				case "endpoint":
					declaration.Public = new(false)
				case "policy":
					declaration.Http.Access.Mode = new(controlv1.Restricted)
				}
				changed, err := outage.f.identity.routes.ConfigureService(t.Context(), outage.service.Id, controlv1.UpdateServiceRequest{
					Protocol: outage.service.Protocol, ExpectedTrustRevision: outage.service.TrustRevision,
					PublisherPool: outage.service.PublisherPool, TargetTls: outage.service.TargetTls,
					Configuration: declaration, ExpectedConfigurationDigest: &digest,
				})
				if err != nil {
					t.Fatal("change public authority during relay outage", err)
				}
				if !changed.Enabled || changed.TrustRevision != outage.service.TrustRevision {
					t.Fatal("endpoint or policy change disabled the service or replaced target trust")
				}
				if change == "endpoint" && (changed.Endpoint == nil || changed.Endpoint.Public || changed.EndpointRevision <= outage.service.EndpointRevision) {
					t.Fatal("endpoint disablement did not change public authority")
				}
				outage.targets.requireClosed(t, time.Now().Add(8*time.Second), time.Time{})
				if delivery == "no-delivery" {
					if outage.targets.messages.Load() != 4 {
						t.Fatal("pending visitor bytes crossed the outage", outage.targets.messages.Load())
					}
					// let the same peer deliver the stream termination after the
					// publisher has independently closed its target sockets.
					outage.packets[0].blockDirect.Store(false)
				}
				outage.requireVisitorsClosed(t)
				outage.requireExactRequests(t)
			})
		}
	}
}
