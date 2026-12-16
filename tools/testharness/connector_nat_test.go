package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConnectorNATControlDatabaseUsesInfrastructureSocket(t *testing.T) {
	for _, component := range []string{"infra", "connector", "publisher", "probe", "preflight"} {
		found := false
		for _, argument := range connectorNATComponentArguments(component, "open-open") {
			value, ok := strings.CutPrefix(argument, "-tnl-test-postgres-url=")
			if !ok {
				continue
			}
			if found {
				t.Fatal("component received multiple control-state database settings")
			}
			found = true
			address, err := url.Parse(value)
			if err != nil || address.Hostname() != "localhost" || address.Path != "/postgres" ||
				address.Query().Get("host") != "/var/run/postgresql" || address.Query().Get("sslmode") != "disable" {
				t.Fatal("control-state database did not use the shared Unix socket")
			}
		}
		if found != (component == "infra") {
			t.Fatal("control-state database settings escaped their infrastructure owner", component)
		}
	}
}

func TestConnectorNATProfiles(t *testing.T) {
	for _, profile := range []string{"open", "easy-strict", "easy-address", "hard-address", "hard-endpoint", "relay-only", "udp-blocked"} {
		for side := range 2 {
			rules, err := connectorNATRules("10.90", profile, side, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, required := range []string{"policy drop", "counter peer_out", "counter peer_in", "jump faults", "snat to"} {
				if !strings.Contains(rules, required) {
					t.Fatalf("%s missing %s", profile, required)
				}
			}
			if (profile == "open" || profile == "easy-address") != strings.Contains(rules, "dnat to") {
				t.Fatalf("%s has incorrect reverse translation", profile)
			}
			if profile == "udp-blocked" && strings.Index(rules, "meta l4proto udp counter name udp_blocked drop") > strings.Index(rules, "ct state established") {
				t.Fatal("UDP block allowed existing flows")
			}
			if profile == "hard-endpoint" && (!strings.Contains(rules, "udp dport & 1 == 0") || strings.Contains(rules, "udp dport 3480")) {
				t.Fatal("hard-endpoint behavior must depend on actual destinations, not special-case the preflight probes")
			}
		}
	}
	for _, profile := range []string{"", "easy", "hard", "easy-strict'; accept"} {
		if _, err := connectorNATRules("10.90", profile, 0, 0); err == nil {
			t.Fatal("accepted invalid profile", profile)
		}
	}
	for _, side := range []int{-1, 2} {
		if _, err := connectorNATRules("10.90", "open", side, 0); err == nil {
			t.Fatal("accepted invalid side")
		}
	}
}

func TestConnectorNATMatrix(t *testing.T) {
	seen := make(map[string]bool)
	for _, scenario := range connectorNATCases() {
		if seen[scenario.Name] {
			t.Fatal("duplicate scenario", scenario.Name)
		}
		seen[scenario.Name] = true
		if scenario.PathSelection != "" && scenario.PathSelection != "auto" && scenario.PathSelection != "prefer-direct" {
			t.Fatal("invalid path-selection mode", scenario)
		}
		for _, profile := range []string{scenario.Connector, scenario.Publisher} {
			if !connectorNATProfileValid(profile) {
				t.Fatal("invalid matrix profile", profile)
			}
		}
	}
	for _, name := range []string{"open--hard-address", "hard-address--open", "easy-address--hard-endpoint", "hard-endpoint--easy-address", "continuity-postgres", "ipv6-blackhole", "no-hairpin", "quality-delay-auto", "quality-delay-prefer-direct", "quality-loss-auto", "quality-loss-prefer-direct", "quality-postgres-auto", "quality-postgres-prefer-direct", "continuity-block-auto", "continuity-postgres-auto"} {
		if !seen[name] {
			t.Fatal("missing required matrix entry", name)
		}
	}
}

func TestConnectorNATQualityFaultsShapeOnlySelectedUDPPaths(t *testing.T) {
	h := &connectorNATLab{prefix: "10.90"}
	peerShaped := false
	for _, action := range []string{
		"quality-delay", "quality-recover", "quality-clear",
		"quality-loss", "quality-recover", "quality-clear",
		"quality-recover", "quality-clear",
	} {
		var commands []string
		h.runCommand = func(_ context.Context, _ string, args ...string) (string, error) {
			commands = append(commands, strings.Join(args, " "))
			return "", nil
		}
		if err := h.action(t.Context(), action); err != nil {
			t.Fatal(err)
		}
		if len(commands) != 2 {
			t.Fatal("quality fault did not cover both routers")
		}
		for side, command := range commands {
			if !strings.Contains(command, []string{"router-a", "router-b"}[side]) {
				t.Fatal("quality fault escaped the routers", command)
			}
			if action == "quality-clear" {
				if !strings.Contains(command, "tc qdisc del") {
					t.Fatal("quality cleanup retained shaping")
				}
				continue
			}
			peer := fmt.Sprintf("10.90.0.%d/32", 3-side)
			want := []string{peer}
			if action == "quality-recover" {
				want = []string{"10.90.0.10/32", "10.90.0.11/32"}
				if strings.Contains(command, "match ip dst "+peer) {
					t.Fatal("quality recovery retained peer shaping")
				}
			}
			for _, destination := range want {
				if !strings.Contains(command, "match ip dst "+destination) {
					t.Fatal("quality fault did not isolate its destinations", command)
				}
			}
			if !strings.Contains(command, "match ip protocol 17 0xff") {
				t.Fatal("quality fault shaped TCP", command)
			}
			if action == "quality-recover" && peerShaped {
				clear := strings.Index(command, "tc filter del")
				if clear < 0 || clear >= strings.Index(command, "tc filter replace") ||
					strings.Contains(command, "root") || strings.Contains(command, "1:3") ||
					!strings.Contains(command, "parent 1:2 handle 20: netem delay 100ms") || strings.Count(command, "flowid 1:2") != 2 {
					t.Fatal("quality recovery dropped delayed peer packets or retained stale filters", command)
				}
			} else if !strings.Contains(command, "root handle 99: pfifo") {
				t.Fatal("quality fault reused a previous queue", command)
			}
			if action == "quality-loss" && (!strings.Contains(command, "match u32 0x2112a442 0xffffffff at 32 flowid 1:1") || !strings.Contains(command, "parent 1: prio 2")) {
				t.Fatal("quality loss can expire STUN consent instead of comparing packet delivery", command)
			}
		}
		peerShaped = action == "quality-delay" || action == "quality-loss"
	}
}

func TestConnectorNATFailedPreflightStopsStartup(t *testing.T) {
	h := &connectorNATLab{private: t.TempDir(), results: t.TempDir(), processes: make(map[string]*connectorNATProcess)}
	done := make(chan struct{})
	close(done)
	h.processes["preflight-connector"] = &connectorNATProcess{done: done, err: errors.New("profile disagrees with preflight")}
	if err := h.await(t.Context(), "infra.ready"); err == nil || !strings.Contains(err.Error(), "preflight") {
		t.Fatalf("failed preflight did not stop native startup: %v", err)
	}
}

func TestConnectorNATCancellationAndPartialStartup(t *testing.T) {
	h := &connectorNATLab{private: t.TempDir(), processes: make(map[string]*connectorNATProcess)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.await(ctx, "infra.ready"); !errors.Is(err, context.Canceled) {
		t.Fatalf("startup did not preserve cancellation: %v", err)
	}
	h.processes["publisher"] = &connectorNATProcess{done: make(chan struct{})}
	if err := h.join(ctx, "publisher"); !errors.Is(err, context.Canceled) {
		t.Fatal("join did not preserve cancellation", err)
	}
	if err := h.write("publisher.stop", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.private, "publisher.stop")); err != nil {
		t.Fatal("partial-startup stop marker missing", err)
	}
}

func TestConnectorNATCommandFailureAndBoundedOutput(t *testing.T) {
	// a missing docker executable is also a command failure, without requiring
	// infrastructure in this routine unit test.
	t.Setenv("PATH", t.TempDir())
	h := &connectorNATLab{root: t.TempDir()}
	if _, err := h.command(t.Context(), "", "version"); err == nil {
		t.Fatal("Docker command failure was lost")
	}
	var output connectorNATBuffer
	input := strings.Repeat("x", 2<<20)
	n, err := output.Write([]byte(input))
	if err != nil || n != len(input) || len(output.String()) != 1<<20 {
		t.Fatal("diagnostics blocked or exceeded their budget", n, err)
	}
}

func TestConnectorNATPartialStartupCleanupRetainsFailures(t *testing.T) {
	operationErr := errors.New("publisher startup failed")
	cleanupErr := errors.New("network removal failed")
	h := &connectorNATLab{private: t.TempDir(), results: t.TempDir(), processes: make(map[string]*connectorNATProcess)}
	done := make(chan struct{})
	close(done)
	h.processes["publisher"] = &connectorNATProcess{done: done, err: operationErr}
	if err := h.write("publisher.joined", true); err != nil {
		t.Fatal(err)
	}
	removed := false
	h.runCommand = func(ctx context.Context, _ string, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			t.Fatal("cleanup inherited a canceled operation context", err)
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, " down ") {
			if _, err := os.Stat(filepath.Join(h.private, "publisher.stop")); err != nil {
				t.Fatal("removed topology before stopping its publisher", err)
			}
			removed = true
			return "", cleanupErr
		}
		return "", nil
	}
	err := h.close()
	if !removed || !errors.Is(err, operationErr) || !errors.Is(err, cleanupErr) {
		t.Fatal("partial-startup cleanup lost an independent failure or left resources", err)
	}
}

func TestConnectorNATJoinMarkerOutlivesExecClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	h := &connectorNATLab{private: t.TempDir(), processes: make(map[string]*connectorNATProcess)}
	done := make(chan struct{})
	close(done)
	h.processes["publisher"] = &connectorNATProcess{done: done, err: context.Canceled}
	// the fixture has joined even though the host's exec client was canceled.
	if err := h.write("publisher.joined", true); err != nil {
		t.Fatal(err)
	}
	if err := h.awaitFile(ctx, "publisher.joined", false); err != nil {
		t.Fatal("a canceled exec client hid the real runtime join", err)
	}
}

func TestConnectorNATFaultsStayOutsideNativeSockets(t *testing.T) {
	h := &connectorNATLab{prefix: "10.90"}
	var scripts []string
	h.runCommand = func(_ context.Context, _ string, args ...string) (string, error) {
		script := strings.Join(args, " ")
		if !strings.Contains(script, "router-a") && !strings.Contains(script, "router-b") {
			t.Fatal("routed loss was injected inside a native socket namespace", script)
		}
		if strings.Contains(script, "hook output") || strings.Contains(script, "hook input") {
			t.Fatal("local filtering can return EPERM instead of simulating remote loss")
		}
		scripts = append(scripts, script)
		return "", nil
	}
	for _, action := range []string{"startup-block", "direct-only", "relay-restore"} {
		if err := h.action(t.Context(), action); err != nil {
			t.Fatal(err)
		}
	}
	if len(scripts) != 6 || !strings.Contains(scripts[2], "8443") || strings.Contains(scripts[2], "9443") {
		t.Fatal("direct-only fence did not isolate relay data from control", scripts)
	}
}

func TestConnectorNATPrefixReservation(t *testing.T) {
	h := &connectorNATLab{project: "test-owner"}
	attempts := 0
	h.runCommand = func(_ context.Context, _ string, args ...string) (string, error) {
		switch strings.Join(args[:2], " ") {
		case "network ls":
			return "one two", nil
		case "network inspect":
			return `[{"IPAM":{"Config":[{"Subnet":"10.90.1.0/24"}]}},{"IPAM":{"Config":[{"Subnet":"fd42:91:3::/64"}]}}]`, nil
		case "network create":
			attempts++
			if attempts == 1 {
				return "", errors.New("invalid pool request: Pool overlaps with other one on this address space")
			}
			if !strings.Contains(strings.Join(args, " "), "tnl.connector-nat.owner=test-owner") {
				t.Fatal("prefix reservation lost its owner")
			}
			return "lease-id\n", nil
		}
		t.Fatal("unexpected allocation command", args)
		return "", nil
	}
	lease, err := h.reservePrefix(t.Context(), 10)
	if err != nil || lease != "lease-id" || h.prefix != "10.93" || attempts != 2 {
		t.Fatal("address reservation did not exclude occupied IPv4/IPv6 or a concurrent IPAM claim", lease, h.prefix, attempts, err)
	}
}

func TestConnectorNATEvidenceSnapshotsAreAtomic(t *testing.T) {
	h := &connectorNATLab{private: t.TempDir(), results: t.TempDir()}
	h.runCommand = func(context.Context, string, ...string) (string, error) {
		return `{"nftables":[{"counter":{"name":"peer_out","packets":1}}]}`, nil
	}
	if err := h.evidence(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				done <- nil
				return
			default:
			}
			data, err := os.ReadFile(filepath.Join(h.private, "router-a-counters.json"))
			if err != nil {
				done <- err
				return
			}
			if !json.Valid(data) {
				done <- errors.New("reader observed a partial network snapshot")
				return
			}
		}
	}()
	for range 100 {
		if err := h.evidence(t.Context()); err != nil {
			cancel()
			<-done
			t.Fatal(err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestConnectorNATCleanupRestoresPrivateOwnerBeforeRemoval(t *testing.T) {
	h := &connectorNATLab{private: t.TempDir(), results: t.TempDir(), privateChowned: true, processes: make(map[string]*connectorNATProcess)}
	restored := false
	h.runCommand = func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		if strings.Contains(command, " chown ") {
			if !strings.Contains(command, fmt.Sprintf("chown %d:%d /lab", os.Getuid(), os.Getgid())) {
				t.Fatal("cleanup did not restore the calling user's directory ownership")
			}
			restored = true
		}
		if strings.Contains(command, " down ") && !restored {
			t.Fatal("removed the setup container before restoring its root-owned bind mount")
		}
		return "", nil
	}
	if err := h.close(); err != nil || !restored {
		t.Fatal("root-owned private directory could be left beneath sticky /tmp", err)
	}
}
