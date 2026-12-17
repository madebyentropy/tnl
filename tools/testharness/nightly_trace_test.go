package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNetworkSuiteSelection(t *testing.T) {
	args := harnessArguments{NetworkSuite: "mixed", NetworkSeed: "42"}
	cases, err := planNATCases("", "nightly", args)
	if err != nil || len(cases) != 3 {
		t.Fatal(cases, err)
	}
	for _, c := range cases {
		if c.Exercise != "mixed" || c.Trace.Seed != 42 {
			t.Fatal(c)
		}
	}
	if _, err := planNATCases("", "nightly-ingress-mixed", args); err == nil {
		t.Fatal("accepted conflicting suite and scenario")
	}
}

func TestFamilyTransitionsAreNightlyOnly(t *testing.T) {
	plan, err := planNATCases("", "nightly", harnessArguments{NetworkSuite: "ip-family"})
	if err != nil {
		t.Fatal(err)
	}
	sides := map[string]int{}
	for _, c := range plan {
		sides[c.Fault]++
		if !c.Direct || c.Topology != "ipv6" {
			t.Fatal("family transitions require a routed IPv6 preflight", c)
		}
	}
	if !reflect.DeepEqual(sides, map[string]int{"connector": 1, "publisher": 1, "both": 1}) {
		t.Fatal("missing independent or simultaneous family changes", sides)
	}
	inflight, err := planNATCases("", "nightly-ip-family-inflight", harnessArguments{})
	if err != nil || len(inflight) != 1 || inflight[0].Fault != "publisher" || inflight[0].Exercise != "ip-family" {
		t.Fatal("lost the in-flight publisher reproducer", err)
	}
	for _, inventory := range []string{"all", "ingress"} {
		cases, err := planNATCases("", inventory, harnessArguments{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			if c.Exercise != "" {
				t.Fatal("nightly case in PR suite", inventory, c.Name)
			}
		}
	}
}

func TestConcurrentRebindRequiresExplicitSelection(t *testing.T) {
	for _, suite := range []string{"", "concurrent"} {
		plan, err := planNATCases("", "nightly", harnessArguments{NetworkSuite: suite})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, c := range plan {
			if c.Name == "nightly-concurrent-rebind" {
				t.Fatal("scheduled a known failing reproducer")
			}
			found = found || c.Name == "nightly-concurrent"
		}
		if !found {
			t.Fatal("lost concurrent handoff")
		}
	}
	if cases, err := planNATCases("", "nightly-concurrent-rebind", harnessArguments{}); err != nil || len(cases) != 1 || cases[0].Exercise != "concurrent" {
		t.Fatal("lost the source change reproducer", err)
	}
}

func TestNightlyNetworkSeedsAndReplay(t *testing.T) {
	root := t.TempDir()
	args := harnessArguments{NetworkSeed: "9007199254740993"}
	plan, err := planNATCases(root, "nightly", args)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string][]uint64)
	for _, c := range plan {
		if c.Exercise == "" || !c.Direct {
			t.Fatalf("unexpected campaign case: %+v", c)
		}
		if c.Trace == nil {
			continue
		}
		if c.randomized() {
			seen[c.Name] = append(seen[c.Name], c.Trace.Seed)
			if c.Trace.Seed != baselineNetworkSeed {
				focused, err := planNATCases(root, c.Name, args)
				if err != nil || !reflect.DeepEqual(focused, []connectorNATCase{c}) {
					t.Fatal("selecting a single workload changed the generated steps", c.Name, err)
				}
			}
		}
		// a recorded setting must win over regeneration from the seed.
		c.Trace.Steps[0].Up = 4321
		data, err := json.Marshal(c.Trace)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "trace.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		replay, err := planNATCases(root, "nightly", harnessArguments{NetworkReplay: "trace.json"})
		if err != nil || !reflect.DeepEqual(replay, []connectorNATCase{c}) {
			t.Fatal("trace replay changed the recorded workload or events", c.Name, err)
		}
	}
	for _, workload := range []string{"connector", "ingress", "postgres"} {
		if got := seen["nightly-"+workload+"-mixed"]; !reflect.DeepEqual(got, []uint64{baselineNetworkSeed, 9007199254740993}) {
			t.Fatal("campaign lost fixed or rotating seed", workload, got)
		}
	}
	for _, name := range []string{"nightly-composed", "nightly-mobility", "nightly-degradation"} {
		if !reflect.DeepEqual(seen[name], []uint64{baselineNetworkSeed, 9007199254740993}) {
			t.Fatal("missing event sequence", name, seen)
		}
	}
}

func TestNetworkEventOverlap(t *testing.T) {
	c := connectorNATCase{Name: "nightly-composed", Exercise: "composed"}
	for seed := range uint64(256) {
		trace := generateNetworkTrace(c, seed)
		var overlap, handoff bool
		total := 0
		for i, s := range trace.Steps {
			total += s.Seconds
			if err := validateNetworkEvent(c, trace.Steps, i, true); err != nil {
				t.Fatal(seed, i, err)
			}
			if s.RelayDown != "" {
				overlap = s.MTU != "" && s.Block != "" && s.LossPercent > 0 && s.Reorder > 0
			}
			if s.Away && s.Block != "" {
				handoff = true
			}
		}
		if !overlap || !handoff || total > 135 {
			t.Fatal("missing overlap or unbounded sequence", seed, total)
		}
		trace.Steps[0].RelayDown = "invalid"
		if validateNetworkEvent(c, trace.Steps, 0, true) == nil {
			t.Fatal("accepted unknown relay")
		}
	}
}

func TestNetworkReplayRejectsInvalidInputsBeforeDocker(t *testing.T) {
	root := t.TempDir()
	for _, args := range []harnessArguments{{NetworkSeed: "-1"}, {NetworkReplay: "trace.json", NetworkSeed: "1"}} {
		if _, err := planNATCases(root, "nightly", args); err == nil {
			t.Fatal("accepted invalid campaign options", args)
		}
	}
	for _, change := range []func(*networkTrace){
		func(trace *networkTrace) { trace.Scenario = "easy-easy" },
		func(trace *networkTrace) { trace.Steps[0].Seconds = 3600 },
		func(trace *networkTrace) { trace.Steps[0].BurstPackets = 0 },
		func(trace *networkTrace) { trace.Steps[0].Name = "relay-a-only" },
		func(trace *networkTrace) { trace.Steps = nil },
	} {
		plan, err := planNATCases(root, "nightly-ingress-mixed", harnessArguments{})
		if err != nil {
			t.Fatal(err)
		}
		trace := plan[0].Trace
		change(trace)
		data, err := json.Marshal(trace)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "trace.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := replayNetworkTrace(path); err == nil {
			t.Fatalf("accepted invalid trace: %s", data)
		}
	}
}

func TestPeerQueueEvidenceRequiresShapedTraffic(t *testing.T) {
	if verifyPeerQueue(`[{"kind":"prio","packets":123},{"kind":"netem","handle":"30:","options":{"seed":7},"packets":0}]`, 7) == nil {
		t.Fatal("unshaped relay traffic counted as peer impairment")
	}
	const dropped = `[{"kind":"netem","handle":"30:","options":{"seed":7},"drops":3}]`
	if verifyPeerQueue(dropped, 8) == nil {
		t.Fatal("accepted a stale queue")
	}
	if err := verifyPeerQueue(dropped, 7); err != nil {
		t.Fatal("lost evidence of a fully dropped burst", err)
	}
}
