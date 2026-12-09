package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestConnectorNATShardsCoverEveryCaseOnce(t *testing.T) {
	seen := make(map[string]bool)
	var loads []int
	for index := 1; index <= 4; index++ {
		value := fmt.Sprintf("%d/4", index)
		cases, err := selectConnectorNATCases("all", value)
		if err != nil {
			t.Fatal(err)
		}
		again, err := selectConnectorNATCases("all", value)
		if err != nil || !reflect.DeepEqual(cases, again) {
			t.Fatal("shard assignment changed", err)
		}
		load := 0
		for _, c := range cases {
			if seen[c.Name] {
				t.Fatal("case ran in multiple shards", c.Name)
			}
			seen[c.Name] = true
			load += connectorNATWeight(c)
		}
		loads = append(loads, load)
		t.Logf("shard=%s scenarios=%d estimated-seconds=%d", value, len(cases), load)
	}
	if len(seen) != 36 || len(seen) != len(connectorNATCases()) {
		t.Fatal("shards lost matrix coverage", len(seen))
	}
	if slices.Max(loads)-slices.Min(loads) > 30 {
		t.Fatal("shards no longer balance the slow cases", loads)
	}
	all, err := selectConnectorNATCases("", "")
	if err != nil || !reflect.DeepEqual(all, connectorNATCases()) {
		t.Fatal("unsharded command changed", err)
	}
	one, err := selectConnectorNATCases("continuity-idle", "1/1")
	if err != nil || len(one) != 1 || one[0].Name != "continuity-idle" {
		t.Fatal("focused command changed", one, err)
	}
}

func TestConnectorNATSelectionRejectsEmptyOrInvalidShards(t *testing.T) {
	for _, input := range [][2]string{{"unknown", ""}, {"all", "0/4"}, {"all", "1/0"}, {"all", "5/4"}, {"all", "1/37"}, {"lan", "2/4"}} {
		if _, err := selectConnectorNATCases(input[0], input[1]); err == nil {
			t.Fatal("accepted empty or invalid selection", input)
		}
	}
}

func TestConnectorNATImageUsesAnExplicitBuildVariant(t *testing.T) {
	const root = "/checkout with spaces"
	source := connectorNATBuildArguments(root, "lab-image", "")
	if !slices.Contains(source, "compiled") || slices.Contains(source, "prepared") {
		t.Fatal("normal local command lost its Linux compilation", source)
	}
	prepared := connectorNATBuildArguments(root, "lab-image", "/native build/package-0.test")
	for _, required := range []string{"prepared", "native=/native build", "TEST_BINARY=package-0.test", "SOURCE_ROOT=" + root} {
		if !slices.Contains(prepared, required) {
			t.Fatal("prepared image lost checked input or original source paths", required, prepared)
		}
	}
	if slices.Contains(prepared, "compiled") {
		t.Fatal("prepared image fell back to compilation", prepared)
	}
	if _, err := connectorNATBuildInput(t.Context(), t.TempDir(), t.TempDir()); err == nil {
		t.Fatal("invalid prepared build silently fell back to compilation")
	}
}

func TestConnectorNATPhaseKeepsTimingAndFailure(t *testing.T) {
	h := &connectorNATLab{results: t.TempDir()}
	cause := errors.New("application failed")
	if err := h.phase("application", func() error { return cause }); !errors.Is(err, cause) {
		t.Fatal("timing hid the assertion failure", err)
	}
	data, err := os.ReadFile(filepath.Join(h.results, "timings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var timings []connectorNATTiming
	if err := json.Unmarshal(data, &timings); err != nil || len(timings) != 1 || timings[0].Phase != "application" || timings[0].Passed || timings[0].Seconds < 0 {
		t.Fatal("failed phase lost its timing", string(data), err)
	}
	h.results = filepath.Join(h.results, "missing")
	var writeErr *os.PathError
	if err := h.phase("cleanup", func() error { return cause }); !errors.Is(err, cause) || !errors.As(err, &writeErr) {
		t.Fatal("timing write lost an independent operation failure", err)
	}
}

func TestConnectorNATContainerInventoryAvoidsComposeForExec(t *testing.T) {
	h := &connectorNATLab{}
	h.runCommand = func(context.Context, string, ...string) (string, error) {
		return "infra id-infra\nconnector id-connector\npublisher id-publisher\nrouter-a id-a\nrouter-b id-b\nouter id-outer\n", nil
	}
	if err := h.loadContainers(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := h.execArguments("router-a", "ip", "route"); !slices.Equal(got, []string{"exec", "id-a", "ip", "route"}) {
		t.Fatal("cached container still launches compose", got)
	}
	for _, output := range []string{"", "infra id-infra", "infra id-one\ninfra id-two", "infra id too-many-fields"} {
		h.runCommand = func(context.Context, string, ...string) (string, error) { return output, nil }
		if err := h.loadContainers(t.Context()); err == nil {
			t.Fatal("accepted incomplete container inventory", output)
		}
	}
}

func TestConnectorNATSetupBatchesWithoutLosingFences(t *testing.T) {
	h := &connectorNATLab{prefix: "10.90", testCase: connectorNATCase{Connector: "easy-strict", Publisher: "hard-endpoint"}}
	var commands []string
	h.runCommand = func(_ context.Context, _ string, args ...string) (string, error) {
		commands = append(commands, strings.Join(args, " "))
		return "", nil
	}
	if err := h.configure(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 7 || !h.privateChowned {
		t.Fatal("setup no longer batches one script per namespace", len(commands))
	}
	for index, subnet := range []string{"10.90.2.0/24", "10.90.1.0/24"} {
		if !strings.Contains(commands[index+2], "ip route add unreachable "+subnet) {
			t.Fatal("setup lost a private-path fence", commands[index+2])
		}
	}
	if !strings.Contains(commands[4], "snat to 10.90.0.2") || !strings.Contains(commands[5], "udp dport & 1 == 0") {
		t.Fatal("batched setup lost the declared router profiles")
	}
}

func TestConnectorNATBatchedDiagnosticsContinueAfterCommandFailure(t *testing.T) {
	directory := t.TempDir()
	for name, body := range map[string]string{"ip": "exit 7", "nft": "echo nft-proof", "conntrack": "echo conntrack-proof", "tc": "echo qdisc-proof"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("sh", "-c", connectorNATDiagnosticScript())
	command.Env = append(os.Environ(), "PATH="+directory)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"exit=7", "$ ip -6 neigh", "nft-proof", "conntrack-proof", "qdisc-proof"} {
		if !strings.Contains(string(output), required) {
			t.Fatal("batched evidence stopped after one failed diagnostic", required, string(output))
		}
	}
}
