package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	publisherservice "github.com/madebyentropy/tnl/internal/publisher/service"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// the explicit directory and component keep this suite out of ordinary runtime
// shards, even when the integration tier is selected.
func TestIntegrationConnectorNATComponent(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	if *connectorNATDirectory == "" || *connectorNATComponent == "" {
		t.Skip("run task go:test:integration:connector-direct:nat")
	}
	connectorNATRequireUnprivileged(t)
	component := *connectorNATComponent
	lifecycle := component
	if component == "ingress" {
		lifecycle = "connector"
	}
	t.Cleanup(func() { connectorNATWrite(t, lifecycle+".joined", true) })
	var scenario connectorNATScenario
	connectorNATAwait(t, t.Context(), "scenario.json", &scenario)
	if scenario.Name == "" || scenario.Name != *connectorNATSelected {
		t.Fatal("NAT lab scenario does not match its explicit test input")
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			found, err := connectorNATRead(lifecycle+".stop", nil)
			if found || err != nil {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() { cancel(); <-stopDone }()
	switch component {
	case "probe":
		runConnectorNATProbe(t, ctx, scenario)
	case "preflight-connector", "preflight-publisher":
		runConnectorNATPreflight(t, ctx, scenario, strings.TrimPrefix(component, "preflight-"))
	case "topology-peer-connector", "topology-peer-publisher":
		runConnectorNATTopologyProbe(t, ctx, scenario, strings.TrimPrefix(component, "topology-peer-"))
	case "infra":
		runConnectorNATInfrastructure(t, ctx, scenario)
	case "publisher":
		runConnectorNATPublisher(t, ctx, scenario)
	case "connector":
		runConnectorNATClient(t, ctx, scenario)
	case "ingress-a":
		runRegionalIngressA(t, ctx, scenario)
	case "ingress":
		if !scenario.Ingress {
			t.Fatal("ingress component requires an ingress NAT scenario")
		}
		runIngressNATClient(t, ctx, scenario)
	default:
		t.Fatal("unknown Linux NAT lab component")
	}
}

func runConnectorNATPublisher(t *testing.T, ctx context.Context, scenario connectorNATScenario) {
	profile, authenticated := connectorNATClient(t, ctx, "publisher")
	person, err := authenticated.Authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := opaqueid.New(opaqueid.IdempotencyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	metadata := controlv1.ServiceMetadata{Protocol: controlv1.Tcp}
	target := ""
	if scenario.Exercise == "concurrent" {
		target = startSharedNATTarget(t, ctx, scenario.Prefix+".2.30:5432")
	} else if scenario.Fault == "postgres" {
		// the application database intentionally stays plaintext across the lab
		// network; this suite proves retained sessions, not database TLS.
		metadata.TargetSecurity = &controlv1.TargetSecurity{AllowPlaintext: true}
		target = scenario.Prefix + ".2.30:5432"
	} else if scenario.Ingress {
		metadata.Protocol = controlv1.ServiceProtocolHTTP
		if scenario.Exercise == "regional" {
			target = newPublicUpgradeTarget(t).address()
		} else {
			target = startIngressNATHTTP(t, ctx)
		}
	} else {
		target = startConnectorNATEcho(t, ctx)
	}
	var configuration *controlv1.ProjectServiceConfiguration
	if scenario.Ingress {
		configuration = &controlv1.ProjectServiceConfiguration{Protocol: &metadata.Protocol, Target: target, TargetSecurity: metadata.TargetSecurity, Public: new(true)}
		if metadata.Protocol == controlv1.ServiceProtocolHTTP {
			configuration.Http = &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: new(controlv1.Anonymous)}}
		}
	}
	service, err := authenticated.Control.CreateService(ctx, person.PersonalTeamId, "nat-proof", key, metadata, configuration)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := authenticated.Control.CreatePublisherEnrollment(ctx, controlv1.CreatePublisherEnrollmentRequest{
		TeamId: service.TeamId, ServiceId: &service.Id, Kind: controlv1.CreatePublisherEnrollmentRequestKindInstalled, Name: "nat-proof"})
	if err != nil {
		t.Fatal(err)
	}
	native, identity, err := publisheridentity.EnrollNative(ctx, profile, publisheridentity.NativeControl{Services: authenticated.Control}, authenticated.Authority, enrollment.EnrollmentKey)
	if err != nil {
		t.Fatal(err)
	}
	var observation connectorNATObservation
	ready := sync.OnceFunc(func() { connectorNATWrite(t, "publisher.ready", service) })
	err = publisherservice.Publish(ctx, publisherservice.RunConfig{
		Control: authenticated.Control, State: profile, Access: native.Access,
		PublisherIdentityID: identity.ClientId, PublisherGrantID: identity.GrantId, PublisherKeyID: identity.KeyId,
		ServiceID: service.Id, Target: target, TransportTLS: connectorNATTLS(t),
		PathSelection: scenario.PathSelection,
		Metadata:      publisheridentity.ServiceMetadata(service),
		Connectivity:  observation.options(t, "publisher"),
		Prepared: func(run controlv1.ServiceRunPreparation) error {
			names := []string{run.Hostname}
			if run.RunHostname != nil {
				names = append(names, *run.RunHostname)
			}
			connectorNATWrite(t, "certificate.names", names)
			return nil
		},
		SuppliedCertificate: func(ctx context.Context) (publisherservice.CertificateMaterial, error) {
			connectorNATAwait(t, ctx, "certificate.ready", nil)
			chain, err := os.ReadFile(filepath.Join(*connectorNATDirectory, "service.pem"))
			if err != nil {
				return publisherservice.CertificateMaterial{}, err
			}
			key, err := os.ReadFile(filepath.Join(*connectorNATDirectory, "service.key"))
			return publisherservice.CertificateMaterial{CertificatePEM: chain, PrivateKeyPEM: key}, err
		},
		Ready: func() error { ready(); return nil },
		ObserveReadiness: func(status publisherservice.RunStatus) {
			connectorNATWrite(t, "publisher.transports", status.Transports)
		},
		ObserveDiagnostic: func(diagnostic publisherservice.Diagnostic) {
			t.Logf("publisher kind=%s phase=%s result=%s code=%s", diagnostic.Kind, diagnostic.Phase, diagnostic.Result, diagnostic.NativeCode)
		},
	})
	if err != nil {
		t.Error("native publisher", err)
	}
}

func startConnectorNATEcho(t *testing.T, ctx context.Context) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections, messages atomic.Int64
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer connection.Close()
				stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
				defer stop()
				scanner := bufio.NewScanner(connection)
				application := false
				for scanner.Scan() {
					if !application {
						connections.Add(1)
						application = true
					}
					line := scanner.Text() + "\n"
					sequence := messages.Add(1) - 1
					if !strings.HasPrefix(line, fmt.Sprintf("%08d:", sequence)) {
						t.Errorf("target received duplicate, reordered, or missing message at sequence %d", sequence)
						return
					}
					if _, err := io.WriteString(connection, line); err != nil {
						if ctx.Err() == nil {
							t.Error("echo response", err)
						}
						return
					}
				}
			})
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		workers.Wait()
		if connections.Load() != 1 {
			t.Errorf("path changes opened %d target connections, want exactly one", connections.Load())
		}
		t.Logf("target connections=%d ordered messages=%d", connections.Load(), messages.Load())
	})
	return listener.Addr().String()
}

func runConnectorNATClient(t *testing.T, ctx context.Context, scenario connectorNATScenario) {
	var network connectorNATNetwork
	network.apply(t, ctx, "startup-block")
	var service controlv1.Service
	connectorNATAwait(t, ctx, "publisher.ready", &service)
	profile, authenticated := connectorNATClient(t, ctx, "connector")
	person, err := authenticated.Authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	control, err := connectorstream.NewControl(authenticated.Control, profile, person.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	var recorded *rebindingControl
	if scenario.Exercise == "ip-family" || scenario.Name == "nightly-concurrent-rebind" {
		// retain the binding phase log and check that recovery never selected
		// another service run, even if the original target stayed open.
		recorded = &rebindingControl{Control: control, t: t}
		control = recorded
		t.Cleanup(func() {
			if selections := recorded.selections.Load(); selections != 1 {
				t.Errorf("resolved the service %d times, want once", selections)
			}
		})
	}
	var observation connectorNATObservation
	f := &privateSeparatedFixture{owner: newRuntimeTopology(t), roots: connectorNATTLS(t), visitorRoots: connectorNATTLS(t)}
	listener, stop := startRuntimeConnector(t, f, service, connectorstream.Config{
		Control: control, IdentityID: person.Identity.Id, Connectivity: observation.options(t, "connector"), PathSelection: scenario.PathSelection})
	defer stop()
	if scenario.Exercise == "concurrent" {
		runConcurrentNAT(t, ctx, scenario, listener.Addr().String(), &network, recorded)
		return
	}
	if scenario.Fault == "postgres" {
		runConnectorNATPostgres(t, ctx, scenario, listener.Addr().String(), &network)
		return
	}
	connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	var sequence int
	replyBudget := 15 * time.Second
	if scenario.Name == "nightly-ip-family-inflight" {
		// the read spans the switch, including activation of the new binding.
		replyBudget = familyRecoveryBudget
	}
	exchange := func() {
		t.Helper()
		message := scenario.message(t, sequence)
		_ = connection.SetDeadline(time.Now().Add(replyBudget))
		if _, err := io.WriteString(connection, message); err != nil {
			t.Fatal("retained TCP write", err)
		}
		reply := make([]byte, len(message))
		if _, err := io.ReadFull(connection, reply); err != nil || string(reply) != message {
			t.Fatalf("retained TCP sequence %d: response matches=%t err=%v", sequence, string(reply) == message, err)
		}
		sequence++
	}
	exchange()
	observation.mu.Lock()
	directAtStartup := false
	for _, state := range observation.States {
		directAtStartup = directAtStartup || state == "direct"
	}
	observation.mu.Unlock()
	if directAtStartup {
		t.Fatal("first application exchange bypassed the kernel-blocked direct path")
	}
	network.apply(t, ctx, "relay-restore")
	if scenario.Exercise == "ip-family" {
		network.runFamilies(t, ctx, scenario, recorded, exchange)
		return
	}
	if scenario.Exercise != "" {
		connectorNATRestoreDirect(t, ctx, scenario, &network, exchange)
	} else {
		connectorNATWaitPath(t, ctx, scenario.Direct, exchange)
	}
	if !scenario.Direct {
		for _, side := range []string{"connector", "publisher"} {
			var result connectorNATObservation
			connectorNATAwait(t, ctx, side+".connectivity", &result)
			for _, state := range result.States {
				if state == "direct" {
					t.Fatal("negative profile found an unplanned direct path")
				}
			}
		}
		if scenario.Publisher == "udp-blocked" {
			var transports [2]string
			connectorNATAwait(t, ctx, "publisher.transports", &transports)
			if transports != [2]string{"wss", "wss"} {
				t.Fatalf("blocked publisher UDP did not use WSS: %v", transports)
			}
		}
		if scenario.Connector == "udp-blocked" || scenario.Publisher == "udp-blocked" {
			network.apply(t, ctx, "evidence")
			router := "router-a"
			if scenario.Publisher == "udp-blocked" {
				router = "router-b"
			}
			requireNATRelayTraffic(t, ctx, router)
			t.Log("WSS relay proof: UDP drops and TCP/TLS relay packets observed while retained application progressed")
		}
		exchange()
		t.Logf("relay proof retained TCP messages=%d", sequence)
		return
	}
	connectorNATDirectOnly(t, ctx, scenario, &network, exchange)
	if scenario.Exercise != "" {
		network.exercise(t, ctx, scenario, exchange)
	}
	if scenario.Quality != "" {
		connectorNATQuality(t, ctx, scenario, &network, exchange)
	}
	beforeFault := connectorNATDirectVisits(t)
	switch scenario.Fault {
	case "block":
		network.apply(t, ctx, "block")
		exchange()
		connectorNATWaitPath(t, ctx, false, exchange)
		network.apply(t, ctx, "restore")
	case "mapping", "conntrack", "impairment":
		network.apply(t, ctx, scenario.Fault)
		exchange()
	case "idle":
		// the lab's real udp conntrack timeout is 15s. application traffic is
		// absent for more than two timeouts; production consent remains enabled.
		_ = connection.SetDeadline(time.Time{})
		timer := time.NewTimer(35 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal(ctx.Err())
		case <-timer.C:
		}
		if afterIdle := connectorNATDirectVisits(t); afterIdle != beforeFault {
			t.Fatal("idle connectivity required a new direct setup instead of retaining its mapping", beforeFault, afterIdle)
		}
		for _, side := range []string{"connector", "publisher"} {
			var idle connectorNATObservation
			connectorNATAwait(t, ctx, side+".connectivity", &idle)
			if len(idle.States) == 0 || idle.States[len(idle.States)-1] != "direct" {
				t.Fatal("idle consent did not keep the direct path ready", side)
			}
		}
	}
	if scenario.Fault != "" {
		if scenario.Fault == "mapping" {
			connectorNATRestoreDirect(t, ctx, scenario, &network, exchange, beforeFault)
		} else {
			connectorNATRestoreDirect(t, ctx, scenario, &network, exchange)
		}
		connectorNATDirectOnly(t, ctx, scenario, &network, exchange)
	}
	// restore and prove the relay path before orderly shutdown. the direct-only
	// proof intentionally withholds relay datagrams; cleanup must not race that
	// path's recovery or leave a fault installed for the remaining runtimes.
	network.apply(t, ctx, "startup-block")
	exchange()
	connectorNATWaitPath(t, ctx, false, exchange)
	exchange()
	t.Logf("direct proof retained TCP messages=%d", sequence)
}

func (scenario connectorNATScenario) message(t *testing.T, sequence int) string {
	t.Helper()
	size := 64
	if scenario.Exercise != "" {
		// make each echo span multiple maximum-size peer packets.
		size = 8 << 10
	}
	random := make([]byte, size)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%08d:%s\n", sequence, hex.EncodeToString(random))
}

func connectorNATDirectOnly(t *testing.T, ctx context.Context, scenario connectorNATScenario, network *connectorNATNetwork, exchange func()) {
	t.Helper()
	network.apply(t, ctx, "evidence")
	ipv6 := strings.HasPrefix(scenario.Topology, "ipv6")
	before := connectorNATPeerCounters(t, ipv6)
	network.apply(t, ctx, "direct-only")
	for range 3 {
		exchange()
	}
	network.apply(t, ctx, "evidence")
	after := connectorNATPeerCounters(t, ipv6)
	if scenario.Topology != "lan" {
		for index := range before {
			if after[index] <= before[index] {
				t.Fatalf("direct-only application exchange did not cross router boundary %d: before=%v after=%v", index, before, after)
			}
		}
	}
	network.apply(t, ctx, "relay-restore")
}

func natRouterCounters(t *testing.T, ctx context.Context, router string) map[string]uint64 {
	t.Helper()
	var rules struct {
		NFTables []struct {
			Counter *struct {
				Name    string
				Packets uint64
			} `json:"counter"`
		} `json:"nftables"`
	}
	connectorNATAwait(t, ctx, router+"-counters.json", &rules)
	counters := make(map[string]uint64)
	for _, entry := range rules.NFTables {
		if c := entry.Counter; c != nil {
			if _, exists := counters[c.Name]; exists {
				t.Fatal("duplicate router counter", router, c.Name)
			}
			counters[c.Name] = c.Packets
		}
	}
	return counters
}

func requireNATRelayTraffic(t *testing.T, ctx context.Context, router string) {
	t.Helper()
	counters := natRouterCounters(t, ctx, router)
	if counters["udp_blocked"] == 0 || counters["relay_tcp"] == 0 {
		t.Fatal("WSS proof requires actual blocked UDP and TCP/TLS relay traffic", router, counters)
	}
}

func connectorNATPeerCounters(t *testing.T, ipv6 bool) (counts [4]uint64) {
	t.Helper()
	out, in := "peer_out", "peer_in"
	if ipv6 {
		out, in = "peer6_out", "peer6_in"
	}
	for index, router := range []string{"router-a", "router-b"} {
		counters := natRouterCounters(t, t.Context(), router)
		var sent, received bool
		counts[index*2], sent = counters[out]
		counts[index*2+1], received = counters[in]
		if !sent || !received {
			t.Fatal("missing peer router counters", router)
		}
	}
	return counts
}
