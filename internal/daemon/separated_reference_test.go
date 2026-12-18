package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/benchworkload"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func prepareReferencePostgres(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	connection, err := pgx.ConnectConfig(ctx, postgresLoadConfig(t, connectLoadService{Target: postgresLoadTarget}, "", true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := connection.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	if _, err := connection.Exec(ctx, benchworkload.PostgresLookupSetup); err != nil {
		t.Fatal(err)
	}
}

var runtimeReference = flag.String("tnl-runtime-load-reference", "", "fixed HTTP, PostgreSQL, connector or ingress reference profile")

type separatedReferenceShape struct {
	Profile, Workload, Scenario    string
	Services, Rate, Workers, Queue int
	Duration                       time.Duration
	HA, CapacityOnly               bool
}

func (s separatedReferenceShape) validate() error {
	if s.Profile == "" {
		return nil
	}
	if !s.HA || !s.CapacityOnly || s.Duration != 30*time.Second {
		return fmt.Errorf("reference profiles require HA, capacity-only orchestration, and a 30-second base window")
	}
	if s.Workload == "connector-udp" || s.Workload == "ingress-peer" {
		direct := s.Profile == "udp-auto" || s.Profile == "udp-prefer-direct"
		local := slices.Contains([]string{"udp-relay-only", "udp-adaptive", "udp-udp-wss", "udp-wss-udp", "udp-wss-wss"}, s.Profile)
		if s.Workload == "ingress-peer" {
			direct = s.Profile == "ingress-direct"
			local = slices.Contains([]string{"ingress-udp-udp", "ingress-udp-wss", "ingress-wss-udp", "ingress-wss-wss", "ingress-adaptive"}, s.Profile)
		}
		direct = direct && s.Scenario == "latency"
		local = local && s.Scenario == "relay-restart"
		if (direct || local) && s.Services == 1 && s.Rate == 64 && s.Workers == 16 && s.Queue == 16 {
			return nil
		}
		return fmt.Errorf("invalid peer reference shape")
	}
	if s.Profile == "postgres" {
		if s.Workload == "postgres" && s.Services == 1 && s.Rate == 256 && s.Workers == 8 && s.Queue == 8 && s.Scenario == "relay-restart" {
			return nil
		}
		return fmt.Errorf("invalid PostgreSQL reference shape")
	}
	if s.Workload != "public-url" || s.Workers != 64 || s.Queue != 64 {
		return fmt.Errorf("HTTP reference profiles require public-url, 64 workers, and 64 queue slots")
	}
	switch s.Profile {
	case "traffic":
		if s.Services == 8 && slices.Contains([]int{32, 128, 256}, s.Rate) &&
			(s.Scenario == "relay-restart" || s.Rate == 128 && slices.Contains([]string{"latency", "packet-loss"}, s.Scenario)) {
			return nil
		}
	case "mixed", "stability":
		if s.Services == 8 && s.Rate == 128 && s.Scenario == "relay-restart" {
			return nil
		}
	case "fault":
		if s.Services == 8 && s.Rate == 128 && slices.Contains([]string{"relay-kill", "control-restart"}, s.Scenario) {
			return nil
		}
	case "fleet":
		if slices.Contains([]int{8, 32}, s.Services) && s.Rate == 128 && s.Scenario == "relay-restart" {
			return nil
		}
	}
	return fmt.Errorf("invalid reference profile shape: %s", s.Profile)
}

// reference phases reuse the separated workload, coordination, resource observers,
// and fault owner. no benchmark owns a second publisher or forwarding engine.
func runSeparatedReference(t *testing.T, database *sql.DB, publishers separatedPublishers) {
	t.Helper()
	sequence := 0
	probe := func(phase benchworkload.Phase) {
		prepareReferencePhase(t, sequence, phase)
		separatedProbe(t, &sequence, phase)
	}
	measure := func(name string, direct bool, duration time.Duration, combined bool, fault bool) {
		urls := publishers.URLs
		if direct {
			urls = referenceDirectURLs(t)
		}
		phase := benchworkload.Phase{Name: name, Direct: direct, URLs: urls, Duration: duration, Reuse: !fault}
		if name == "direct-new" || name == "tunnel-new" {
			phase.Reuse = false
		}
		if combined {
			phase.Combined = true
			phase.Bandwidth = &benchworkload.BandwidthConfig{Direction: benchworkload.BandwidthBidirectional, Streams: 8, BytesPerSecond: 4_000_000}
			// the fixed reference topology assigns contiguous service pairs to
			// application listeners. use the same busy targets on both paths.
			phase.URLs, phase.BandwidthURLs = referenceTrafficPartition(urls)
		}
		prepareReferencePhase(t, sequence, phase)
		before := separatedCapture(t, database, name+"-before")
		stopSamples := func() {}
		if !fault {
			stopSamples = sampleSeparatedResources(t, name)
		}
		phase.Start = time.Now().Add(time.Second)
		separatedWrite(t, fmt.Sprintf("phase-%d", sequence), phase)
		sequence++
		var restart separatedRestart
		var repaired time.Time
		if fault {
			// visitors are already offering traffic when the process disappears.
			waitUntilIntegrationTime(t, phase.Start.Add(5*time.Second))
			if *runtimeLoadScenario == "relay-kill" {
				separatedWrite(t, "fault.request", "relay-kill")
				separatedWait(t, "fault.applied", 15*time.Second, &restart)
				separatedWait(t, "fault.restored", 45*time.Second, &restart.Restored)
			} else {
				control := separatedNames("controls")[0]
				separatedWrite(t, control+".restart", true)
				separatedWait(t, control+".stopped", 15*time.Second, &restart)
				separatedWait(t, control+".restarted", 70*time.Second, &restart.Restored)
			}
			repaired = separatedWaitForRecovery(t, database, publishers, 45*time.Second)
		}
		waitUntilIntegrationTime(t, phase.Start.Add(duration))
		results := separatedCollectVisitors(t, name, 15*time.Second)
		stopSamples()
		after := separatedCapture(t, database, name+"-after")
		// preserve raw request times and explicit fault boundaries. summaries
		// are calculated from those samples, never inferred from log messages.
		separatedResult(t, name+"-reference", struct {
			Start, End        time.Time
			Fault             separatedRestart
			Repaired          time.Time
			DatabaseExchanges uint64
		}{phase.Start, phase.Start.Add(duration), restart, repaired, referenceDatabaseExchanges(before, after)})
		// the reference collector validates offer accounting and calculates exact
		// latencies from streamed artifacts, without coordinator-side row copies.
		if combined {
			separatedReportBandwidth(t, name, phase.Start, duration, phase.Bandwidth, results, true)
		}
		if (name == "direct" || name == "tunnel") && (*runtimeReference == "mixed" || *runtimeReference == "stability" || fault) {
			if fault {
				// streams on a killed relay may end. a control restart must not
				// end otherwise healthy visitor streams.
				if *runtimeLoadScenario == "control-restart" {
					separatedReportHeld(t, name, results, 32, false, true, false)
				}
			} else {
				separatedReportHeld(t, name, results, 32, false, true, false)
			}
		}
		assertSeparatedNoMemoryLimitEvents(t, name, before, after)
	}

	// warm both paths before collecting samples; reverse the measured path order
	// on alternate repetitions through the orchestrator's reference-order flag.
	measure("warmup-direct", true, 10*time.Second, false, false)
	measure("warmup-tunnel", false, 10*time.Second, false, false)
	switch *runtimeReference {
	case "traffic":
		if *referenceReverse {
			measure("tunnel", false, 30*time.Second, false, false)
			measure("direct", true, 30*time.Second, false, false)
		} else {
			measure("direct", true, 30*time.Second, false, false)
			measure("tunnel", false, 30*time.Second, false, false)
		}
		if *runtimeLoadRPS == 128 && !runtimeEarlyFault(*runtimeLoadScenario) {
			measure("direct-new", true, 30*time.Second, false, false)
			measure("tunnel-new", false, 30*time.Second, false, false)
		}
	case "mixed":
		probe(benchworkload.Phase{Name: "open-direct", Direct: true, URLs: referenceDirectURLs(t), HeldStreams: 32})
		measure("direct", true, 30*time.Second, true, false)
		probe(benchworkload.Phase{Name: "close-direct", Direct: true, URLs: referenceDirectURLs(t), CloseHeld: true})
		probe(benchworkload.Phase{Name: "open-tunnel", URLs: publishers.URLs, HeldStreams: 32})
		measure("tunnel", false, 30*time.Second, true, false)
		probe(benchworkload.Phase{Name: "close-tunnel", URLs: publishers.URLs, CloseHeld: true})
	case "stability":
		probe(benchworkload.Phase{Name: "open-tunnel", URLs: publishers.URLs, HeldStreams: 32})
		measure("tunnel", false, 10*time.Minute, false, false)
		probe(benchworkload.Phase{Name: "close-tunnel", URLs: publishers.URLs, CloseHeld: true})
	case "fleet":
		before := separatedCapture(t, database, "quiet-before")
		start := time.Now()
		waitUntilIntegrationTime(t, start.Add(60*time.Second))
		after := separatedCapture(t, database, "quiet-after")
		separatedResult(t, "quiet", struct {
			Duration          time.Duration
			DatabaseExchanges uint64
		}{time.Since(start), referenceDatabaseExchanges(before, after)})
	case "fault":
		probe(benchworkload.Phase{Name: "open-tunnel", URLs: publishers.URLs, HeldStreams: 32})
		measure("tunnel", false, 100*time.Second, false, true)
		probe(benchworkload.Phase{Name: "close-tunnel", URLs: publishers.URLs, CloseHeld: true})
	default:
		t.Fatal("unknown reference profile")
	}
	separatedWrite(t, "close-half", true)
	for shard := range separatedNames("publishers") {
		separatedWait(t, separatedPublisherShardKey(shard, "close-half.done"), 30*time.Second, nil)
	}
	separatedWrite(t, fmt.Sprintf("reference-prepare-%d", sequence), benchworkload.Phase{Done: true})
	if runtimeEarlyFault(*runtimeLoadScenario) {
		separatedWrite(t, "fault.release", true)
		separatedWait(t, "fault.restored", 15*time.Second, nil)
	}
	// shutdown assertions remain with the existing owner and cover every run.
	verifySeparatedShutdown(t, database, len(publishers.URLs))
}

func prepareReferencePhase(t *testing.T, sequence int, phase benchworkload.Phase) {
	t.Helper()
	separatedWrite(t, fmt.Sprintf("reference-prepare-%d", sequence), phase)
	for _, visitor := range separatedNames("visitors") {
		separatedWait(t, fmt.Sprintf("reference-prepared-%d.%s", sequence, visitor), 30*time.Second, nil)
	}
}

func referenceDirectURLs(t *testing.T) []string {
	t.Helper()
	var urls []string
	for _, app := range separatedNames("apps") {
		urls = append(urls, "https://direct-"+app+"."+separatedDomain)
	}
	return urls
}

func referenceTrafficPartition(urls []string) (interactive, busy []string) {
	return slices.Clone(urls[len(urls)/2:]), slices.Clone(urls[:len(urls)/2])
}

func prepareReferenceVisitorTokens(t *testing.T, publishers separatedPublishers) {
	t.Helper()
	owner := newRuntimeTopology(t)
	_, client := connectLoadClient(t, t.Context(), owner)
	tokens := make(map[string]string)
	for _, run := range publishers.Runs {
		grant, err := client.Control.CreateServiceHTTPGrant(t.Context(), run.ServiceID, controlv1.CreateVisitorCredentialRequest{Kind: "token", ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal("prepare protected reference visitor", err)
		}
		tokens[run.URL()] = grant.Permission.VisitorToken
	}
	data, err := json.Marshal(tokens)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/load/reference-visitors.json", data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readReferenceVisitorTokens(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("/load/reference-visitors.json")
	if err != nil {
		t.Fatal(err)
	}
	var tokens map[string]string
	if err := json.Unmarshal(data, &tokens); err != nil || len(tokens) == 0 {
		t.Fatal("invalid protected reference visitor credentials")
	}
	return tokens
}

var referenceReverse = flag.Bool("tnl-runtime-load-reference-reverse", false, "measure tunneled traffic before its direct control")

func TestReferenceTrafficPartition(t *testing.T) {
	interactive, busy := referenceTrafficPartition([]string{"q0", "w1", "q2", "w3", "q4", "w5", "q6", "w7"})
	if !slices.Equal(busy, []string{"q0", "w1", "q2", "w3"}) || !slices.Equal(interactive, []string{"q4", "w5", "q6", "w7"}) {
		t.Fatalf("busy and interactive services must use separate targets and both transports: %v %v", interactive, busy)
	}
	plan, err := newSeparatedPlan("public-url", "relay-restart", "publisher", 8, true)
	if err != nil {
		t.Fatal(err)
	}
	for shard, publisher := range plan["publishers"] {
		for _, index := range plan["publisher-indexes."+publisher] {
			if slices.Contains([]string{"0", "1", "2", "3"}, index) != (shard < 2) {
				t.Fatal("reference partition no longer matches application ownership")
			}
		}
	}
}

func TestReferenceShapeRejectsUnstatedWorkloads(t *testing.T) {
	valid := separatedReferenceShape{"traffic", "public-url", "relay-restart", 8, 128, 64, 64, 30 * time.Second, true, true}
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*separatedReferenceShape){
		func(s *separatedReferenceShape) { s.Services = 4 },
		func(s *separatedReferenceShape) { s.Rate = 127 },
		func(s *separatedReferenceShape) { s.Workers = 128 },
		func(s *separatedReferenceShape) { s.HA = false },
		func(s *separatedReferenceShape) { s.Scenario = "relay-kill" },
		func(s *separatedReferenceShape) { s.Profile = "unknown" },
	} {
		shape := valid
		change(&shape)
		if shape.validate() == nil {
			t.Fatalf("unstated workload accepted: %+v", shape)
		}
	}
}

func TestConnectorReferencePathConditions(t *testing.T) {
	for profile, scenario := range map[string]string{
		"udp-prefer-direct": "latency", "udp-auto": "latency",
		"udp-adaptive": "relay-restart", "udp-relay-only": "relay-restart",
	} {
		shape := separatedReferenceShape{profile, "connector-udp", scenario, 1, 64, 16, 16, 30 * time.Second, true, true}
		if err := shape.validate(); err != nil {
			t.Fatal(profile, err)
		}
		for _, other := range []string{"latency", "relay-restart", "relay-kill"} {
			shape.Scenario = other
			if other != scenario && shape.validate() == nil {
				t.Fatalf("%s accepted %s", profile, other)
			}
		}
	}
}

func referenceDatabaseExchanges(before, after separatedSnapshot) uint64 {
	count := func(snapshot separatedSnapshot) uint64 {
		var total uint64
		for role, families := range snapshot.Metrics {
			if len(role) < 7 || role[:7] != "control" {
				continue
			}
			for _, family := range families {
				if family.GetName() == "tnl_database_query_duration_seconds" {
					for _, metric := range family.Metric {
						total += metric.GetHistogram().GetSampleCount()
					}
				}
			}
		}
		return total
	}
	a, b := count(before), count(after)
	if b < a {
		return 0
	}
	return b - a
}
