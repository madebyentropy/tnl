package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestHarnessArgumentsPreserveChildCommand(t *testing.T) {
	arguments := []string{"postgres", "--", "go", "test", "-race", "-run=^Test(A,B)$", "-args", "-tnl-test-tier=integration"}
	parsed, err := parseHarnessArguments(arguments)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Service != "postgres" || !reflect.DeepEqual(parsed.Command, arguments[2:]) {
		t.Fatalf("parsed test command = %+v", parsed)
	}
	sharded, err := parseHarnessArguments(append([]string{"--tnl-test-shard=2/4"}, arguments...))
	if err != nil || sharded.TestShard != "2/4" || !reflect.DeepEqual(sharded.Command, arguments[2:]) {
		t.Fatalf("parsed sharded command = %+v, %v", sharded, err)
	}
	for _, input := range [][]string{{"mysql", "--", "go", "test"}, {"mysql-tls", "--", "go", "test"}, {"postgres-tls", "--", "go", "test"}, {"postgres-pooler", "--", "go", "test"}, {"redis", "--", "go", "test"}, {"connections", "--", "go", "test"}, {"dns"}, {"runtime"}, {"connector-nat"}} {
		if _, err := parseHarnessArguments(input); err != nil {
			t.Fatalf("parse %v: %v", input, err)
		}
	}
}

func TestHarnessUsageIncludesConnections(t *testing.T) {
	_, err := parseHarnessArguments([]string{"connections"})
	if err == nil || !strings.Contains(err.Error(), "redis|connections -- go test") {
		t.Fatalf("connections usage = %v", err)
	}
}

func TestHarnessArgumentsRejectInvalidCommands(t *testing.T) {
	for _, input := range [][]string{{}, {"unknown"}, {"postgres"}, {"postgres", "--"}, {"postgres", "go", "test"}, {"ssh", "--", "go", "test"}, {"dns", "--", "go", "test"}, {"runtime", "--", "go", "test"}, {"--tnl-test-shard=0/4", "postgres", "--", "go", "test"}, {"--tnl-test-shard=1/4", "dns"}, {"prepare", "--", "go", "test"}, {"--tnl-test-build-directory=build", "dns"}} {
		if _, err := parseHarnessArguments(input); err == nil {
			t.Errorf("accepted %v", input)
		}
	}
}

func TestHarnessArgumentsPrepareAndReuseBuildsExplicitly(t *testing.T) {
	for _, service := range []string{"prepare", "postgres", "connections"} {
		parsed, err := parseHarnessArguments([]string{"--tnl-test-build-directory=build", service, "--", "go", "test", "-race", "."})
		if err != nil || parsed.Service != service || parsed.BuildDirectory != "build" ||
			!reflect.DeepEqual(parsed.Command, []string{"go", "test", "-race", "."}) {
			t.Fatalf("prepared %s invocation = %+v, %v", service, parsed, err)
		}
	}
	parsed, err := parseHarnessArguments([]string{"--tnl-test-build-directory=build", "--tnl-test-shard=2/4", "connector-nat"})
	if err != nil || parsed.Service != "connector-nat" || parsed.BuildDirectory != "build" || parsed.TestShard != "2/4" {
		t.Fatalf("prepared NAT invocation = %+v, %v", parsed, err)
	}
}
