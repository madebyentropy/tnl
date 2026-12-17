package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	clientauth "github.com/madebyentropy/tnl/internal/client/auth"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/policy/controloutage"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/relayservices"
	"github.com/madebyentropy/tnl/internal/transport/peer"
)

var connectorNATDirectory = flag.String("tnl-connector-nat-dir", "", "private disposable Linux NAT lab directory")
var connectorNATComponent = flag.String("tnl-connector-nat-component", "", "Linux NAT lab component")
var connectorNATSelected = flag.String("tnl-connector-nat-scenario", "", "selected Linux NAT lab scenario")

const connectorNATOrigin = "https://control.nat.integration.test:9443"

type connectorNATScenario struct {
	Name, Connector, Publisher, Topology, Fault, Prefix string
	PathSelection                                       pathselection.Mode
	Quality                                             string
	Exercise                                            string
	Conditions                                          []struct {
		Name    string
		Seconds int
	}
	Direct  bool
	Ingress bool
}

func connectorNATWrite(t *testing.T, name string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(*connectorNATDirectory, name)
	if err := os.WriteFile(path+".tmp", data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func connectorNATRead(name string, value any) (bool, error) {
	data, err := os.ReadFile(filepath.Join(*connectorNATDirectory, name))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if value != nil {
		err = json.Unmarshal(data, value)
	}
	return err == nil, err
}

func connectorNATAwait(t *testing.T, ctx context.Context, name string, value any) {
	t.Helper()
	deadline, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		found, err := connectorNATRead(name, value)
		if err != nil {
			t.Fatal(err)
		}
		if found {
			return
		}
		select {
		case <-deadline.Done():
			t.Fatalf("wait for lab observation %s: %v", name, deadline.Err())
		case <-ticker.C:
		}
	}
}

type connectorNATNetwork struct {
	sequence int
	timeline []networkInterval
}

func (n *connectorNATNetwork) apply(t *testing.T, ctx context.Context, action string) {
	t.Helper()
	t.Logf("network action=%s", action)
	connectorNATWrite(t, fmt.Sprintf("network-%d.request", n.sequence), action)
	connectorNATAwait(t, ctx, fmt.Sprintf("network-%d.done", n.sequence), nil)
	n.sequence++
}

type connectorNATObservation struct {
	mu       sync.Mutex
	States   []peer.ConnectivityState
	Attempts []peer.ConnectivityAttempt
}

func (o *connectorNATObservation) options(t *testing.T, side string) peer.ConnectivityOptions {
	save := func() {
		// bounded observations contain public outcomes only, never candidates,
		// packet keys, authorization tokens or private error causes.
		if len(o.States) > 128 || len(o.Attempts) > 128 {
			t.Error("connectivity observation budget exhausted")
			return
		}
		connectorNATWrite(t, side+".connectivity", struct {
			States   []peer.ConnectivityState
			Attempts []peer.ConnectivityAttempt
		}{o.States, o.Attempts})
	}
	return peer.ConnectivityOptions{
		Observe: func(state peer.ConnectivityState) {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.States = append(o.States, state)
			save()
		},
		ObserveAttempt: func(attempt peer.ConnectivityAttempt) {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.Attempts = append(o.Attempts, attempt)
			save()
		},
	}
}

func connectorNATWaitPath(t *testing.T, ctx context.Context, direct bool, exchange func(), after ...[2]int) {
	t.Helper()
	deadline, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		all := true
		for index, side := range []string{"connector", "publisher"} {
			var observation connectorNATObservation
			found, err := connectorNATRead(side+".connectivity", &observation)
			if err != nil {
				t.Fatal(err)
			}
			current := peer.ConnectivityState("")
			visits := 0
			for _, state := range observation.States {
				if state == peer.ConnectivityDirect {
					visits++
				}
				if state != peer.ConnectivityChecking {
					current = state
				}
			}
			if direct {
				all = all && found && current == peer.ConnectivityDirect
				if len(after) != 0 {
					all = all && visits > after[0][index]
				}
			} else {
				all = all && found && current == peer.ConnectivityRelay && len(observation.Attempts) > 0
			}
		}
		if all {
			return
		}
		// readiness is observed while the original application keeps making
		// progress. a stalled stream cannot pass by reporting a path transition.
		exchange()
		select {
		case <-deadline.Done():
			for _, side := range []string{"connector", "publisher"} {
				data, _ := os.ReadFile(filepath.Join(*connectorNATDirectory, side+".connectivity"))
				t.Logf("%s connectivity: %s", side, data)
			}
			t.Fatalf("required direct=%t path did not become usable: %v", direct, deadline.Err())
		case <-ticker.C:
		}
	}
}

func connectorNATDirectVisits(t *testing.T) (visits [2]int) {
	t.Helper()
	for index, side := range []string{"connector", "publisher"} {
		var observation connectorNATObservation
		connectorNATAwait(t, t.Context(), side+".connectivity", &observation)
		for _, state := range observation.States {
			if state == peer.ConnectivityDirect {
				visits[index]++
			}
		}
	}
	return visits
}

func connectorNATTLS(t *testing.T) *tls.Config {
	t.Helper()
	pem, err := os.ReadFile(filepath.Join(*connectorNATDirectory, "roots.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid lab root")
	}
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
}

func connectorNATClient(t *testing.T, ctx context.Context, side string) (*clientstate.Store, *clientauth.Client) {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: connectorNATTLS(t)}
	t.Cleanup(transport.CloseIdleConnections)
	state, err := clientstate.OpenWithOptions(ctx, filepath.Join(*connectorNATDirectory, side+"-state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	authenticated, err := clientauth.Authenticate(ctx, clientauth.Config{ServerEndpoint: connectorNATOrigin, State: state, HTTPClient: &http.Client{Transport: transport, Timeout: 10 * time.Second}, Diagnostics: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := state.Server(ctx, connectorNATOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return profile, authenticated
}

func runConnectorNATInfrastructure(t *testing.T, ctx context.Context, scenario connectorNATScenario) {
	databaseURL := testutil.NewDisposablePostgresDatabaseURL(t, "connector-nat")
	owner := newRuntimeTopology(t)
	if err := controlstate.Migrate(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
	database, err := controlstate.Open(ctx, databaseURL, serviceRuntimeStorageKey, "", naming.ManagedURLModeSimple)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, cancel := context.WithCancel(context.Background())
	control := &daemon{database: database, cancel: cancel, componentDone: make(chan error, 1), startedAt: time.Now()}
	owner.ownDaemon(daemonconfig.RoleControl, control)
	ca := newTestCertificateAuthority(t)
	if err := os.WriteFile(filepath.Join(*connectorNATDirectory, "roots.pem"), ca.certificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	secure := serviceRuntimeTLS(t, ca, "control.nat.integration.test", "control.private.integration.test")
	config := connectorNATControlConfig()
	listener := serviceRuntimeListener(t, owner)
	var private net.Listener
	if scenario.Ingress {
		private, err = net.Listen("tcp4", scenario.Prefix+".0.10:9444")
		if err != nil {
			t.Fatal(err)
		}
		owner.cleanupResource(t, func() { _ = private.Close() })
		ports, err := config.ServicePortInventory()
		if err != nil {
			t.Fatal(err)
		}
		if err := database.ConfigureIngressServicePorts(ctx, controlstate.PrimaryIngressPoolID, ports.Ranges()); err != nil {
			t.Fatal(err)
		}
		connectorNATWrite(t, "ingress.control", private.Addr().String())
	} else {
		private = serviceRuntimeListener(t, owner)
	}
	config.ControlListen, config.PrivateControlListen = listener.Addr().String(), private.Addr().String()
	config.ControlTrustedProxies, config.ControlProxyMode = []string{"127.0.0.1/32"}, "single-xff"
	tcpNetwork, udpNetwork, controlAddress := "tcp4", "udp4", scenario.Prefix+".0.10:9443"
	if scenario.Exercise == "ip-family" {
		tcpNetwork, udpNetwork, controlAddress = "tcp", "udp", ":9443"
		// expire silently stranded publisher connections before the retained
		// peer's 30s idle deadline. the new family still needs both claims.
		config.QUICIdleTimeout = 4 * time.Second
	}
	public, err := net.Listen(tcpNetwork, controlAddress)
	if err != nil {
		t.Fatal(err)
	}
	serveIntegrationControlProxy(t, owner, public, config.ControlListen, secure)
	serviceTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}}
	owner.cleanupResource(t, serviceTransport.CloseIdleConnections)
	serviceHTTP := &http.Client{Transport: serviceTransport, Timeout: 10 * time.Second}
	secrets, err := serverhttp.NewBearerSecrets(serviceRuntimeClusterSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	control.controlTLS, control.serviceHTTP, control.clusterSecret, control.clusterSecrets = secure, serviceHTTP, serviceRuntimeClusterSecret, secrets
	control.relayClientTLS = &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}
	if err := database.PrepareVisitorSigningKeys(ctx, connectorNATOrigin, time.Now()); err != nil {
		t.Fatal(err)
	}
	var planned []relayProcessSettings
	for index, id := range []string{"relay-a", "relay-b"} {
		address := fmt.Sprintf("%s.0.%d:8443", scenario.Prefix, 10+index)
		if scenario.Exercise == "ip-family" {
			address = []string{":8443", ":8445"}[index]
		}
		tcp, err := net.Listen(tcpNetwork, address)
		if err != nil {
			t.Fatal(err)
		}
		owner.cleanupResource(t, func() { _ = tcp.Close() })
		udp, err := net.ListenPacket(udpNetwork, address)
		if err != nil {
			t.Fatal(err)
		}
		owner.cleanupResource(t, func() { _ = udp.Close() })
		settings := planFixtureRelaySockets(t, owner, config, ca, id, tcp, udp)
		if scenario.Exercise == "regional" {
			settings.runtime.region = []string{regionWest, regionEast}[index]
		}
		if scenario.Ingress {
			// ingress lives across the NAT, not in this process's loopback.
			_ = settings.internalListener.Close()
			_ = settings.internalPacket.Close()
			internalAddress := fmt.Sprintf("%s.0.%d:8444", scenario.Prefix, 10+index)
			internal, err := net.Listen("tcp4", internalAddress)
			if err != nil {
				t.Fatal(err)
			}
			forwarding, err := net.ListenPacket("udp4", internalAddress)
			if err != nil {
				_ = internal.Close()
				t.Fatal(err)
			}
			owner.cleanupResource(t, func() { _ = internal.Close(); _ = forwarding.Close() })
			settings.internalListener, settings.internalPacket, settings.internalAddress = internal, forwarding, internalAddress
		}
		planned = append(planned, settings)
	}
	config.ProcessEnrollmentFile = relayservices.File(t,
		relayservices.New("relay-a", planned[0].runtime.region, planned[0].tlsServerName, planned[0].relayAddress),
		relayservices.New("relay-b", planned[1].runtime.region, planned[1].tlsServerName, planned[1].relayAddress))
	handler, err := newPublicAPIHandler(lifetime, config, time.Now(), serviceHTTP, database, observability.New("control"), control, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := controlSettingsFrom(config)
	settings.listener = listener
	if err := control.startControl(settings, handler); err != nil {
		t.Fatal(err)
	}
	privateSettings := privateControlSettingsFrom(config)
	privateSettings.listener = private
	if err := control.startPrivateControlAPIs(lifetime, privateSettings, observability.New("control")); err != nil {
		t.Fatal(err)
	}
	f := &privateSeparatedFixture{owner: owner, roots: &tls.Config{RootCAs: ca.roots, MinVersion: tls.VersionTLS13}, serviceHTTP: serviceHTTP,
		tcpAddresses: make(map[string]string), quicAddresses: make(map[string]string)}
	for _, relay := range planned {
		f.runFixtureRelay(t, relay)
	}
	for _, side := range []string{"publisher", "connector"} {
		state, err := clientstate.OpenWithOptions(ctx, filepath.Join(*connectorNATDirectory, side+"-state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
		if err != nil {
			t.Fatal(err)
		}
		saveRuntimeOIDCSession(t, state, connectorNATOrigin, databaseURL, config.ManagedDomain)
		if err := state.Close(); err != nil {
			t.Fatal(err)
		}
	}
	connectorNATWrite(t, "infra.ready", true)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	issued := false
	var repair func()
	var retired string
	for {
		if scenario.Exercise == "regional" && repair == nil && retired == "" {
			if ok, err := connectorNATRead("relay-a.stop", nil); err != nil {
				t.Fatal(err)
			} else if ok {
				retired = f.relayProcesses["relay-a"].process.relays[0].processRunID
				repair = stopRebindingRelay(t, f, "relay-a")
				connectorNATWrite(t, "relay-a.absent", true)
			}
		}
		if repair != nil {
			if ok, err := connectorNATRead("relay-a.restart", nil); err != nil {
				t.Fatal(err)
			} else if ok {
				repair()
				repair = nil
				current := f.relayProcesses["relay-a"].process.relays[0].processRunID
				if current == retired || current == "" {
					t.Fatal("relay A restarted with stale identity")
				}
				connectorNATWrite(t, "relay-a.current", current)
			}
		}
		var names []string
		found, err := connectorNATRead("certificate.names", &names)
		if err != nil {
			t.Fatal(err)
		}
		if found && !issued {
			if len(names) == 0 || len(names) > 4 {
				t.Fatal("invalid fixture certificate identifiers")
			}
			material := ca.issue(t, names[0], names[1:]...)
			for name, pem := range map[string][]byte{"service.pem": material.certificatePEM, "service.key": material.privateKeyPEM} {
				if err := os.WriteFile(filepath.Join(*connectorNATDirectory, name), pem, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			connectorNATWrite(t, "certificate.ready", true)
			issued = true
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// both NAT compositions use the same control, lease, capacity and relay defaults.
func connectorNATControlConfig() daemonconfig.Config {
	return daemonconfig.Config{
		Role: daemonconfig.RoleControl, ServerDomain: "private.integration.test", ManagedDomain: "apps.private.integration.test", ManagedURLMode: naming.ManagedURLModeSimple,
		ControlURL: connectorNATOrigin,
		OIDCIssuer: testOIDCIssuer, OIDCClientID: "server", StorageKey: serviceRuntimeStorageKey,
		AccessTokenLifetime: time.Hour, RefreshTokenLifetime: 24 * time.Hour,
		ControlOutageTolerance: controloutage.DefaultTolerance, ServiceRunLeaseDuration: controloutage.DefaultServiceRunLease,
		IngressLeaseDuration: 30 * time.Second, RelayLeaseDuration: 30 * time.Second, LeaseRenewalInterval: 10 * time.Second, ControlRetryInterval: time.Second,
		VisitorConnectionLimit: 128, PublisherConnectionLimit: 64, RelayStreamCapacity: 128, PublisherConnectionStreamLimit: 128,
		QUICIdleTimeout: time.Minute, DrainTimeout: time.Second, ClientHelloConnectionLimit: 128,
	}
}

func connectorNATRequireUnprivileged(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal("Linux NAT lab requires /proc", err)
	}
	if os.Geteuid() == 0 || !strings.Contains(string(data), "CapEff:\t0000000000000000") {
		t.Fatal("native NAT lab runtimes must run unprivileged with no effective capabilities")
	}
}
