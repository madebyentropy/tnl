package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// scheduling estimates come from the serial lab run, not traversal deadlines.
// longest cases go first into the lightest shard; every case keeps its own lab.
func connectorNATWeight(c connectorNATCase) int {
	switch {
	case c.Quality != "":
		return 80
	case c.Fault == "idle":
		return 65
	case c.Topology != "":
		return 43
	case c.Connector == "udp-blocked" || c.Publisher == "udp-blocked":
		return 42
	case c.Fault == "postgres":
		return 40
	case !c.Direct:
		return 37
	default:
		return 30
	}
}

func selectConnectorNATCases(selected, value string) ([]connectorNATCase, error) {
	shard, err := parseTestShard(value)
	if err != nil {
		return nil, err
	}
	var cases []connectorNATCase
	inventory := connectorNATCases()
	if selected == "ingress" || strings.HasPrefix(selected, "ingress-") {
		inventory = ingressNATCases()
	} else if selected == "nightly" || strings.HasPrefix(selected, "nightly-") {
		inventory = nightlyNATCases()
		// keep failing reproducers individually selectable.
		switch selected {
		case "nightly-concurrent-rebind":
			inventory = append(inventory, connectorNATCase{Name: selected, Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Exercise: "concurrent", PathSelection: "prefer-direct"})
		case "nightly-ip-family-inflight":
			inventory = append(inventory, connectorNATCase{Name: selected, Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Topology: "ipv6", Exercise: "ip-family", Fault: "publisher", PathSelection: "prefer-direct"})
		}
	}
	for _, c := range inventory {
		if selected == "" || selected == "all" || selected == "ingress" || selected == "nightly" || selected == c.Name {
			cases = append(cases, c)
		}
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("unknown connector NAT scenario %q", selected)
	}
	if shard.count > len(cases) {
		return nil, errors.New("connector NAT shard count exceeds the selected scenario count")
	}
	ordered := slices.Clone(cases)
	slices.SortStableFunc(ordered, func(a, b connectorNATCase) int {
		return connectorNATWeight(b) - connectorNATWeight(a)
	})
	loads := make([]int, shard.count)
	owners := make(map[string]int, len(cases))
	for _, c := range ordered {
		lightest := 0
		for index, load := range loads {
			if load < loads[lightest] {
				lightest = index
			}
		}
		owners[c.Name] = lightest + 1
		loads[lightest] += connectorNATWeight(c)
	}
	cases = slices.DeleteFunc(cases, func(c connectorNATCase) bool { return owners[c.Name] != shard.index })
	fmt.Printf("connector NAT shard=%d/%d scenarios=%d\n", shard.index, shard.count, len(cases))
	return cases, nil
}

func connectorNATBuildArguments(root, image, binary string) []string {
	args := []string{"build", "--file", "tests/integration/fixtures/connector-nat/Dockerfile", "--tag", image}
	if binary == "" {
		args = append(args, "--target", "compiled")
	} else {
		args = append(args, "--target", "prepared", "--build-context", "native="+filepath.Dir(binary),
			"--build-arg", "TEST_BINARY="+filepath.Base(binary), "--build-arg", "SOURCE_ROOT="+root)
	}
	return append(args, ".")
}

func connectorNATBuildInput(ctx context.Context, root, directory string) (string, error) {
	if directory == "" {
		return "", nil
	}
	if runtime.GOOS != "linux" {
		return "", errors.New("connector NAT prepared builds require a native Linux runner")
	}
	prepared, err := reuseTestBuild(ctx, root, directory, []string{"go", "test", "-race", "./internal/daemon"})
	if err != nil {
		return "", err
	}
	return prepared.binaries[0].path, nil
}

type connectorNATTiming struct {
	Phase   string  `json:"phase"`
	Seconds float64 `json:"seconds"`
	Passed  bool    `json:"passed"`
}

func (h *connectorNATLab) phase(name string, run func() error) error {
	start := time.Now()
	err := run()
	elapsed := time.Since(start)
	h.timings = append(h.timings, connectorNATTiming{name, elapsed.Seconds(), err == nil})
	fmt.Printf("connector NAT scenario=%s phase=%s elapsed=%s passed=%t\n", h.testCase.Name, name, elapsed.Round(time.Millisecond), err == nil)
	data, marshalErr := json.MarshalIndent(h.timings, "", "  ")
	if marshalErr != nil {
		return errors.Join(err, marshalErr)
	}
	return errors.Join(err, os.WriteFile(filepath.Join(h.results, "timings.json"), append(data, '\n'), 0o600))
}
