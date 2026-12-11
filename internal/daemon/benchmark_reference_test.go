//go:build darwin || linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/benchworkload"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/benchmark"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/peer"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const referencePayload = 1024
const referenceRequests = 64
const referenceTransfer = 16 << 20

// measure the real native owners against disposable PostgreSQL and a local CA.
// setup, compilation, and server startup are outside the measurement windows.
func TestBenchmarkReferenceRuntime(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	count := benchmark.Samples(t)
	results := &benchmark.Measurements{}
	for _, transport := range []string{"quic", "wss"} {
		t.Run(transport, func(t *testing.T) {
			blockedControl := make(map[string]*atomic.Bool)
			plan := func(owner *runtimeTopology, cfg daemonconfig.Config, ca *testCertificateAuthority) []relayProcessSettings {
				var relays []relayProcessSettings
				for index := range count + 2 {
					id := fmt.Sprintf("reference-relay-%d", index)
					blockedControl[id] = new(atomic.Bool)
					relays = append(relays, planFixtureRelay(t, owner, cfg, ca, id))
				}
				return relays
			}
			relayHTTP := func(id string, original *http.Client) *http.Client {
				client := *original
				base, ok := original.Transport.(*http.Transport)
				if !ok {
					t.Fatal("reference relay requires a native HTTP transport")
				}
				transport := base.Clone()
				// the proxy hook runs before every request, including pool reuse,
				// without bypassing the native client's verified TLS transport.
				transport.Proxy = func(request *http.Request) (*url.URL, error) {
					if blockedControl[id].Load() {
						return nil, net.ErrClosed
					}
					if base.Proxy != nil {
						return base.Proxy(request)
					}
					return nil, nil
				}
				client.Transport = transport
				return &client
			}
			f := newServiceRuntimeFixtureRelayHTTP(t, false, nil, true, nil, plan, relayHTTP,
				func(cfg *daemonconfig.Config, _ *http.Transport, _ *testCertificateAuthority) {
					cfg.RequireProxyHeader = true
					cfg.IngressTrustedProxies = []string{"127.0.0.1/32"}
				})
			// fill the immutable dial maps before any publisher worker starts.
			for _, settings := range f.plannedRelays {
				for _, address := range []string{settings.relayAddress, settings.connectorAddress} {
					f.tcpAddresses[address] = settings.tcpListener.Addr().String()
					f.quicAddresses[address] = settings.udpPacket.LocalAddr().String()
				}
			}
			startSeparatedPrivateIngress(t, f, 0, transport, nil)
			front := serviceRuntimeListener(t, f.owner)
			startSplitIngressProxy(t, f.owner, front, f.ingressAddresses[0])
			target := httptest.NewServer(benchworkload.Origin(referencePayload))
			cleanupIntegrationHTTPServer(t, target, f.owner)
			visitor := benchworkload.Visitor{
				Roots: f.visitorRoots.RootCAs, Address: front.Addr().String(), PayloadBytes: referencePayload,
			}
			quic, wss := referenceTransports(f, transport)
			var service controlv1.Service
			var address string
			for sample := range count {
				service = referenceHTTPService(t, f, fmt.Sprintf("reference-%d", sample), target.Listener.Addr().String())
				started := time.Now()
				stop := startPrivateHTTPPublisher(t, f, service, target.Listener.Addr().String(), func(cfg *publisherservice.RunConfig) {
					cfg.RelayQUIC, cfg.RelayWebSocket = quic, wss
					cfg.Connectivity.DisableDirect = true
					cfg.Connect = func(ctx context.Context, bound *publisherservice.Bound, slot uint8, options publisherservice.ConnectOptions) (publisherservice.SlotSession, error) {
						// keep recovery on the measured transport rather than falling
						// back from QUIC to the deliberately disabled WSS connector.
						options.PreferWebSocket = transport == "wss"
						session, err := bound.ConnectSlot(ctx, slot, options)
						if err != nil {
							t.Logf("reference connection slot=%d: %v", slot, err)
						}
						return session, err
					}
				})
				address = "https://" + service.Endpoint.Hostname
				privateWait(t, 30*time.Second, func(ctx context.Context) (bool, error) {
					row := visitor.Request(ctx, address, time.Now())
					if row.Error != "" {
						return false, errors.New(row.Error)
					}
					return true, nil
				})
				results.Duration("publish.ready."+transport, time.Since(started))
				if sample != count-1 {
					stop()
				}
			}
			session, err := visitor.PrepareHTTP(t.Context(), []string{address})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			for range count {
				for _, connection := range []string{"new", "reused"} {
					var latencies []time.Duration
					for range referenceRequests {
						request := visitor.Request
						if connection == "reused" {
							request = session.Request
						}
						row := request(t.Context(), address, time.Now())
						if row.Error != "" {
							t.Fatal("reference HTTP request", row.Error)
						}
						latencies = append(latencies, row.Duration)
					}
					results.Latencies("http."+connection, transport, latencies)
				}
				for _, direction := range []string{"upload", "download"} {
					elapsed, err := session.Transfer(t.Context(), address, direction, referenceTransfer)
					if err != nil {
						t.Fatal("reference transfer", err)
					}
					results.Add("transfer."+direction+"."+transport, float64(referenceTransfer)/(1<<20)/elapsed.Seconds())
				}
			}
			session.Close()
			postgres, stopPostgres := referencePostgres(t, f, transport)
			for range count {
				referenceSQLLatencies(t, results, transport, postgres)
			}
			stopPostgres()
			for range count {
				referenceResources(t, results, transport, "idle", visitor, address)
				referenceResources(t, results, transport, "active", visitor, address)
			}
			for sample := range count {
				referenceRecovery(t, results, f, transport, sample, visitor, address, service.Id, blockedControl)
			}
		})
	}
	results.Write(t, "runtime")
}

func referenceTransports(f *privateSeparatedFixture, transport string) (muxsession.Connector, muxsession.Connector) {
	quic, wss := f.connectors()
	if transport == "quic" {
		wss = privateDisabledConnector()
	} else {
		quic = privateDisabledConnector()
	}
	return quic, wss
}

func referenceHTTPService(t *testing.T, f *privateSeparatedFixture, name, target string) controlv1.Service {
	t.Helper()
	protocol := controlv1.ServiceProtocolHTTP
	mode := controlv1.VisitorAccessMode("anonymous")
	service, err := f.identity.routes.CreateService(t.Context(), f.identity.teamID, name, name,
		controlv1.ServiceMetadata{Protocol: protocol},
		&controlv1.ProjectServiceConfiguration{Protocol: &protocol, Public: new(true), Target: target,
			Http: &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: &mode}}})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func referencePostgres(t *testing.T, f *privateSeparatedFixture, transport string) (*pgx.ConnConfig, func()) {
	t.Helper()
	target, err := pgx.ParseConfig(f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	protocol := controlv1.Postgres
	service, err := f.identity.routes.CreateService(t.Context(), f.identity.teamID, "reference-db", "reference-db",
		controlv1.ServiceMetadata{Protocol: protocol},
		&controlv1.ProjectServiceConfiguration{Protocol: &protocol, Target: net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))})
	if err != nil {
		t.Fatal(err)
	}
	quic, wss := referenceTransports(f, transport)
	stopPublisher := startPrivateHTTPPublisher(t, f, service, net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))), func(cfg *publisherservice.RunConfig) {
		cfg.RelayQUIC, cfg.RelayWebSocket = quic, wss
		cfg.Connectivity.DisableDirect = true
	})
	person, err := f.identity.authority.IdentityContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	control, err := connectorstream.NewControl(f.identity.routes, f.identity.state, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	listener, stopConnector := startRuntimeConnector(t, f, service, connectorstream.Config{
		Control: control, IdentityID: person.Identity.Id, RelayQUIC: quic, RelayWebSocket: wss,
		Connectivity: peer.ConnectivityOptions{DisableDirect: true},
	})
	target.Host, target.Port = "127.0.0.1", uint16(listener.Addr().(*net.TCPAddr).Port)
	target.TLSConfig, target.Fallbacks = f.visitorRoots.Clone(), nil
	target.TLSConfig.ServerName = service.Endpoint.Hostname
	target.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	return target, func() { stopConnector(); stopPublisher() }
}

func referenceSQLLatencies(t *testing.T, results *benchmark.Measurements, transport string, cfg *pgx.ConnConfig) {
	t.Helper()
	for _, kind := range []string{"new", "reused"} {
		var samples []time.Duration
		var session *pgx.Conn
		if kind == "reused" {
			var err error
			session, err = pgx.ConnectConfig(t.Context(), cfg.Copy())
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close(context.WithoutCancel(t.Context()))
			var value int
			if err := session.QueryRow(t.Context(), "SELECT 1").Scan(&value); err != nil || value != 1 {
				t.Fatal("warm PostgreSQL connection", err)
			}
		}
		for range referenceRequests {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			started := time.Now()
			current := session
			var err error
			if current == nil {
				current, err = pgx.ConnectConfig(ctx, cfg.Copy())
			}
			var value int
			if err == nil {
				err = current.QueryRow(ctx, "SELECT 1").Scan(&value)
			}
			elapsed := time.Since(started)
			if kind == "new" && current != nil {
				err = errors.Join(err, current.Close(ctx))
			}
			cancel()
			if err != nil || value != 1 {
				t.Fatal("reference PostgreSQL query", err)
			}
			samples = append(samples, elapsed)
		}
		results.Latencies("postgres."+kind, transport, samples)
	}
}

func referenceResources(t *testing.T, results *benchmark.Measurements, transport, phase string, visitor benchworkload.Visitor, address string) {
	t.Helper()
	var held []*benchworkload.HeldStream
	defer func() {
		for _, stream := range held {
			if err := stream.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	if phase == "active" {
		for range 32 {
			stream, err := visitor.Hold(t.Context(), address)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, stream)
		}
	}
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	results.Add("resources."+phase+".heap."+transport, float64(memory.HeapAlloc))
	cpu := referenceCPU(t)
	started := time.Now()
	if phase == "active" {
		result, err := visitor.Run(t.Context(), benchworkload.VisitorConfig{Rate: 32, Workers: 4, QueueSlots: 8, Duration: time.Second}, []string{address})
		if err != nil || result.Err() != nil {
			t.Fatal("reference active workload", errors.Join(err, result.Err()))
		}
	} else if err := benchworkload.WaitUntil(t.Context(), started.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	results.Add("resources."+phase+".cpu."+transport, 100*float64(referenceCPU(t)-cpu)/float64(time.Since(started)))
	for _, stream := range held {
		if !stream.Alive() {
			t.Fatal("reference held connection closed during measurement")
		}
	}
}

func referenceCPU(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

func referenceRecovery(t *testing.T, results *benchmark.Measurements, f *privateSeparatedFixture, transport string, sample int, visitor benchworkload.Visitor, address, serviceID string, blockedControl map[string]*atomic.Bool) {
	t.Helper()
	next := fmt.Sprintf("reference-relay-%d", sample+2)
	f.startFixtureRelay(t, next)
	var lost string
	if err := f.inspect.QueryRowContext(t.Context(), `SELECT s.relay_id FROM control.service_connection_slots s
		JOIN control.service_runs r ON r.id=s.service_run_id
		WHERE r.service_id=$1 AND r.closed_at IS NULL AND s.state='ready' ORDER BY s.connection_slot LIMIT 1`, serviceID).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	failed := f.relayProcesses[lost].process
	started := time.Now()
	// a killed process cannot send a release or graceful drain to control.
	blockedControl[lost].Store(true)
	failed.cancel()
	for _, relay := range failed.relays {
		for _, close := range []func() error{relay.tcpListener.Close, relay.internalListener.Close, relay.udpListener.Close, relay.serviceRegistry.Close} {
			if err := close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Fatal("interrupt reference relay", err)
			}
		}
	}
	var failures int
	privateWait(t, 75*time.Second, func(call context.Context) (bool, error) {
		row := visitor.Request(call, address, time.Now())
		if row.Error != "" {
			failures++
		}
		var ready int
		err := f.inspect.QueryRowContext(call, `SELECT count(*) FROM control.service_connection_slots s
			JOIN control.service_runs r ON r.id=s.service_run_id
			JOIN control.relay_leases l ON l.relay_id=s.relay_id AND l.relay_run_id=s.relay_run_id
				AND l.relay_lease_revision=s.relay_lease_revision
			WHERE r.service_id=$1 AND r.closed_at IS NULL AND r.state='ready' AND s.state='ready'
				AND s.session_open AND s.relay_id<>$2 AND NOT l.draining AND l.lease_expires_at>now()`, serviceID, lost).Scan(&ready)
		return ready == 2 && row.Error == "", err
	})
	results.Duration("recovery.redundancy."+transport, time.Since(started))
	results.Add("recovery.failures."+transport, float64(failures))
}
