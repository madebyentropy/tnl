package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// this runner owns only the disposable network. the daemon test binary owns
// native composition and application assertions; private ipc never carries data
// between the application and its target.
type connectorNATCase struct {
	Name, Connector, Publisher, Topology, Fault string
	PathSelection, Quality                      string
	Exercise                                    string
	Trace                                       *networkTrace
	Direct                                      bool
	Ingress                                     bool
}

func connectorNATCases() []connectorNATCase {
	cases := []connectorNATCase{
		{Name: "open-open", Connector: "open", Publisher: "open", Direct: true},
		{Name: "easy-easy", Connector: "easy-strict", Publisher: "easy-strict", Direct: true},
	}
	for _, hard := range []string{"hard-address", "hard-endpoint"} {
		for _, easy := range []string{"open", "easy-strict", "easy-address", hard} {
			for reverse := range 2 {
				if easy == hard && reverse == 1 {
					continue
				}
				a, b := easy, hard
				if reverse == 1 {
					a, b = b, a
				}
				cases = append(cases, connectorNATCase{Name: a + "--" + b, Connector: a, Publisher: b, Direct: easy == "open" || easy == "easy-address"})
			}
		}
	}
	cases = append(cases,
		connectorNATCase{Name: "hard-address--hard-endpoint", Connector: "hard-address", Publisher: "hard-endpoint"},
		connectorNATCase{Name: "hard-endpoint--hard-address", Connector: "hard-endpoint", Publisher: "hard-address"})
	for reverse := range 2 {
		a, b := "open", "easy-strict"
		if reverse == 1 {
			a, b = b, a
		}
		cases = append(cases, connectorNATCase{Name: a + "--" + b, Connector: a, Publisher: b, Direct: true})
	}
	for _, restriction := range []string{"relay-only", "udp-blocked"} {
		for reverse := range 2 {
			a, b := restriction, "easy-strict"
			if reverse == 1 {
				a, b = b, a
			}
			cases = append(cases, connectorNATCase{Name: a + "--" + b, Connector: a, Publisher: b})
		}
	}
	for _, fault := range []string{"block", "mapping", "conntrack", "idle", "impairment", "postgres"} {
		cases = append(cases, connectorNATCase{Name: "continuity-" + fault, Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Fault: fault})
	}
	for _, topology := range []string{"lan", "nested", "hairpin", "no-hairpin", "ipv6", "ipv6-blackhole"} {
		cases = append(cases, connectorNATCase{Name: topology, Connector: "easy-strict", Publisher: "easy-strict", Direct: topology != "no-hairpin", Topology: topology})
	}
	// traversal cases assert the original preference independently of quality.
	for index := range cases {
		cases[index].PathSelection = "prefer-direct"
	}
	for _, mode := range []string{"auto", "prefer-direct"} {
		for _, quality := range []string{"delay", "loss", "postgres"} {
			c := connectorNATCase{Name: "quality-" + quality + "-" + mode, Connector: "easy-strict", Publisher: "easy-strict", Direct: true, PathSelection: mode, Quality: quality}
			if quality == "postgres" {
				c.Fault, c.Quality = "postgres", "delay"
			}
			cases = append(cases, c)
		}
	}
	for _, fault := range []string{"block", "postgres"} {
		cases = append(cases, connectorNATCase{Name: "continuity-" + fault + "-auto", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Fault: fault})
	}
	return cases
}

type connectorNATLab struct {
	root, private, results, project, prefix, image, file string
	env                                                  []string
	processes                                            map[string]*connectorNATProcess
	testCase                                             connectorNATCase
	runCommand                                           func(context.Context, string, ...string) (string, error)
	lanBlocked                                           bool
	privateChowned                                       bool
	containers                                           map[string]string
	timings                                              []connectorNATTiming
}

type connectorNATProcess struct {
	done chan struct{}
	err  error
}

// connectorNATBuffer keeps failures useful without an unbounded ci log or
// blocking a child whose output exceeds the diagnostic budget.
type connectorNATBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *connectorNATBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if remaining := (1 << 20) - b.b.Len(); remaining > 0 {
		_, _ = b.b.Write(p[:min(remaining, len(p))])
	}
	return len(p), nil
}

func (b *connectorNATBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func runConnectorNAT(ctx context.Context, root string, arguments harnessArguments) (result error) {
	start := time.Now()
	defer func() {
		fmt.Printf("connector NAT total=%s passed=%t\n", time.Since(start).Round(time.Millisecond), result == nil)
	}()
	count := 1
	if value := os.Getenv("COUNT"); value != "" {
		var err error
		count, err = strconv.Atoi(value)
		if err != nil || count < 1 || count > 20 {
			return errors.New("COUNT must be between 1 and 20")
		}
	}
	cases, err := planNATCases(root, os.Getenv("SCENARIO"), arguments)
	if err != nil {
		return err
	}
	binary, err := connectorNATBuildInput(ctx, root, arguments.BuildDirectory)
	if err != nil {
		return err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	image := "tnl-connector-nat:" + hex.EncodeToString(nonce[:])
	build := exec.CommandContext(ctx, "docker", connectorNATBuildArguments(root, image, binary)...)
	build.Dir, build.Stdout, build.Stderr = root, os.Stdout, os.Stderr
	buildStart := time.Now()
	if err := build.Run(); err != nil {
		return fmt.Errorf("build race-enabled Linux NAT fixture: %w", err)
	}
	fmt.Printf("connector NAT phase=image elapsed=%s prepared=%t\n", time.Since(buildStart).Round(time.Millisecond), binary != "")
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := exec.CommandContext(cleanup, "docker", "image", "rm", image).Run(); err != nil {
			result = errors.Join(result, fmt.Errorf("remove disposable NAT fixture image: %w", err))
		}
	}()
	for round := range count {
		for _, c := range cases {
			if err := ctx.Err(); err != nil {
				return errors.Join(result, err)
			}
			fmt.Printf("connector NAT round=%d scenario=%s\n", round+1, c.Name)
			if err := runConnectorNATCase(ctx, root, image, c, round); err != nil {
				result = errors.Join(result, fmt.Errorf("connector NAT %s round %d: %w", c.Name, round+1, err))
				if c.Exercise == "" {
					return result
				}
			}
		}
	}
	return result
}

func runConnectorNATCase(parent context.Context, root, image string, c connectorNATCase, round int) (result error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	private, err := os.MkdirTemp("", "tnl-connector-nat-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(private); err != nil {
			result = errors.Join(result, fmt.Errorf("remove private NAT fixture files: %w", err))
		}
	}()
	if err := os.Chmod(private, os.ModeSticky|0o777); err != nil {
		return err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	results := os.Getenv("RESULTS")
	if results == "" {
		results = filepath.Join(root, "bench-results", "connector-nat")
	}
	if !filepath.IsAbs(results) {
		results = filepath.Join(root, results)
	}
	results, err = filepath.Abs(filepath.Join(results, fmt.Sprintf("%s-%d-%s", c.Name, round+1, hex.EncodeToString(nonce[:3]))))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(results, 0o700); err != nil {
		return err
	}
	if c.Trace != nil {
		fmt.Printf("network scenario=%s seed=%d replay=%s\n", c.Name, c.Trace.Seed, filepath.Join(results, "trace.json"))
		data, err := json.MarshalIndent(c.Trace, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(results, "trace.json"), data, 0o600); err != nil {
			return err
		}
	}
	h := &connectorNATLab{root: root, image: image, private: private, results: results, project: "tnl-nat-" + hex.EncodeToString(nonce[:]), prefix: fmt.Sprintf("10.%d", 80+int(nonce[0])%150), processes: make(map[string]*connectorNATProcess), testCase: c}
	lease, err := h.reservePrefix(ctx, int(nonce[0])%150)
	if err != nil {
		return err
	}
	defer func() {
		removal, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err := h.command(removal, "", "network", "rm", lease)
		result = errors.Join(result, err)
	}()
	snapshot, err := os.CreateTemp("", "tnl-connector-nat-compose-*.yaml")
	if err != nil {
		return err
	}
	h.file = snapshot.Name()
	defer func() { result = errors.Join(result, os.Remove(h.file)) }()
	if err := snapshot.Close(); err != nil {
		return err
	}
	composeData, err := os.ReadFile(filepath.Join(root, "tests/integration/fixtures/connector-nat/compose.yaml"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(h.file, composeData, 0o644); err != nil {
		return err
	}
	h.env = append(os.Environ(), "NAT_IMAGE="+image, "NAT_PRIVATE="+private, "NAT_PREFIX="+h.prefix, "NAT_V6="+strings.Split(h.prefix, ".")[1])
	defer func() { result = errors.Join(result, h.phase("cleanup", h.close)) }()
	manifest := map[string]any{"Name": c.Name, "Connector": c.Connector, "Publisher": c.Publisher, "Topology": c.Topology, "Fault": c.Fault, "Direct": c.Direct, "Prefix": h.prefix, "PathSelection": c.PathSelection, "Quality": c.Quality, "Ingress": c.Ingress}
	if c.Exercise != "" {
		manifest["Exercise"] = c.Exercise
	}
	if c.Trace != nil {
		manifest["Conditions"] = c.Trace.Steps
	}
	if err := h.write("scenario.json", manifest); err != nil {
		return err
	}
	if err := h.phase("start", func() error {
		if _, err := h.compose(ctx, "up", "--detach", "--wait"); err != nil {
			return err
		}
		return h.loadContainers(ctx)
	}); err != nil {
		return err
	}
	if err := h.phase("configure", func() error { return h.configure(ctx) }); err != nil {
		return err
	}
	if err := h.phase("preflight", func() error { return h.preflight(ctx) }); err != nil {
		return err
	}
	if err := h.phase("native-start", func() error {
		for _, side := range []string{"infra", "publisher", "connector"} {
			component := side
			if c.Ingress && side == "connector" {
				component = "ingress"
			}
			if err := h.start(ctx, side, side, component); err != nil {
				return err
			}
			if side != "connector" && !(c.Ingress && side == "publisher") {
				if err := h.await(ctx, side+".ready"); err != nil {
					return err
				}
			}
		}
		if c.Ingress {
			return h.await(ctx, "publisher.ready")
		}
		return nil
	}); err != nil {
		return err
	}
	return h.phase("application", func() error { return h.drive(ctx) })
}

func (h *connectorNATLab) preflight(ctx context.Context) error {
	if err := h.start(ctx, "probe", "infra", "probe"); err != nil {
		return err
	}
	if err := h.await(ctx, "probe.ready"); err != nil {
		return err
	}
	for _, side := range []string{"connector", "publisher"} {
		if err := h.start(ctx, "preflight-"+side, side, "preflight-"+side); err != nil {
			return err
		}
		checkFlush := h.testCase.Fault == "conntrack" && side == "connector"
		if checkFlush {
			if err := h.await(ctx, "preflight-connector.json"); err != nil {
				return err
			}
			if err := h.action(ctx, "conntrack"); err != nil {
				return err
			}
			if err := h.write("preflight-conntrack.done", true); err != nil {
				return err
			}
		}
		if err := h.join(ctx, "preflight-"+side); err != nil {
			return err
		}
		if checkFlush {
			drops, err := h.routerPackets(ctx, "router-a", "unmapped_udp")
			if err != nil {
				return err
			}
			if drops != 1 {
				return fmt.Errorf("expected one unmapped UDP reply after the preflight flush, got %d", drops)
			}
		}
	}
	for side, profile := range []string{h.testCase.Connector, h.testCase.Publisher} {
		rules, err := connectorNATRules(h.prefix, profile, side, 0)
		if err != nil {
			return err
		}
		if err := h.nft(ctx, []string{"router-a", "router-b"}[side], rules); err != nil {
			return err
		}
		name := "preflight-" + []string{"connector", "publisher"}[side] + ".json"
		data, err := os.ReadFile(filepath.Join(h.private, name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(h.results, name), data, 0o600); err != nil {
			return err
		}
	}
	if err := h.clearProbeState(ctx); err != nil {
		return err
	}
	if err := h.topology(ctx); err != nil {
		return err
	}
	if h.testCase.Topology != "" {
		for _, side := range []string{"connector", "publisher"} {
			name := "topology-preflight-" + side
			if err := h.start(ctx, name, side, "preflight-"+side); err != nil {
				return err
			}
			if err := h.join(ctx, name); err != nil {
				return err
			}
		}
		for _, side := range []string{"connector", "publisher"} {
			if err := h.start(ctx, "topology-peer-"+side, side, "topology-peer-"+side); err != nil {
				return err
			}
		}
		for _, side := range []string{"connector", "publisher"} {
			if err := h.join(ctx, "topology-peer-"+side); err != nil {
				return err
			}
		}
		switch h.testCase.Topology {
		case "nested", "hairpin", "no-hairpin":
			if err := h.nft(ctx, "outer", "flush set inet outer_fence endpoints\n"); err != nil {
				return err
			}
		}
	}
	if err := h.write("probe.stop", true); err != nil {
		return err
	}
	if err := h.join(ctx, "probe"); err != nil {
		return err
	}
	if err := h.clearProbeState(ctx); err != nil {
		return err
	}
	if h.testCase.Exercise == "handoff" || h.testCase.Exercise == "concurrent" || h.testCase.mobile() {
		return h.prepareHandoff(ctx)
	}
	if h.testCase.Exercise == "ip-family" {
		return h.prepareFamilies(ctx)
	}
	return nil
}

func (h *connectorNATLab) clearProbeState(ctx context.Context) error {
	for _, service := range []string{"router-a", "router-b", "outer", "connector", "publisher", "infra"} {
		script := "conntrack -F\n"
		profile := h.testCase.Connector
		if service == "router-b" {
			profile = h.testCase.Publisher
		}
		if (service == "router-a" || service == "router-b") && profile != "udp-blocked" {
			script += "nft flush set inet fence contacted\nnft flush set inet fence endpoints\n"
		}
		if err := h.script(ctx, service, script); err != nil {
			return err
		}
	}
	return nil
}

func (h *connectorNATLab) command(ctx context.Context, input string, args ...string) (string, error) {
	if h.runCommand != nil {
		return h.runCommand(ctx, input, args...)
	}
	command := exec.CommandContext(ctx, "docker", args...)
	command.Dir, command.Env = h.root, h.env
	command.Stdin = strings.NewReader(input)
	var output connectorNATBuffer
	command.Stdout, command.Stderr = &output, &output
	err := command.Run()
	if err != nil {
		return output.String(), fmt.Errorf("docker %s: %w\n%s", strings.Join(args[:min(3, len(args))], " "), err, output.String())
	}
	return output.String(), nil
}

func (h *connectorNATLab) compose(ctx context.Context, args ...string) (string, error) {
	return h.command(ctx, "", append([]string{"compose", "--project-name", h.project, "--file", h.file}, args...)...)
}

func (h *connectorNATLab) exec(ctx context.Context, service string, args ...string) (string, error) {
	return h.command(ctx, "", h.execArguments(service, args...)...)
}

func (h *connectorNATLab) execArguments(service string, args ...string) []string {
	if id := h.containers[service]; id != "" {
		return append([]string{"exec", id}, args...)
	}
	// partial compose startup may fail before ids can be read. diagnostics
	// still try to reach surviving containers without changing cleanup order.
	return append([]string{"compose", "--project-name", h.project, "--file", h.file, "exec", "--no-TTY", service}, args...)
}

func (h *connectorNATLab) loadContainers(ctx context.Context) error {
	output, err := h.compose(ctx, "ps", "--format", "{{.Service}} {{.ID}}")
	if err != nil {
		return err
	}
	containers := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || containers[fields[0]] != "" {
			return errors.New("invalid connector NAT container inventory")
		}
		containers[fields[0]] = fields[1]
	}
	for _, service := range []string{"infra", "connector", "publisher", "router-a", "router-b", "outer"} {
		if containers[service] == "" {
			return fmt.Errorf("connector NAT container inventory is missing %s", service)
		}
	}
	h.containers = containers
	return nil
}

func (h *connectorNATLab) script(ctx context.Context, service, script string) error {
	_, err := h.exec(ctx, service, "sh", "-eu", "-c", script)
	return err
}

func (h *connectorNATLab) write(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	path := filepath.Join(h.private, name)
	if err := os.WriteFile(path+".tmp", data, 0o666); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (h *connectorNATLab) start(ctx context.Context, name, service, component string) error {
	args := connectorNATComponentArguments(component, h.testCase.Name)
	command := exec.CommandContext(ctx, "docker", h.execArguments(service, args...)...)
	command.Dir, command.Env = h.root, h.env
	log, err := os.Create(filepath.Join(h.results, name+".log"))
	if err != nil {
		return err
	}
	var output connectorNATBuffer
	// only bounded, sanitized test output is retained; never copy /lab state.
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		_ = log.Close()
		return err
	}
	p := &connectorNATProcess{done: make(chan struct{})}
	h.processes[name] = p
	go func() {
		defer close(p.done)
		p.err = command.Wait()
		_, writeErr := io.WriteString(log, output.String())
		p.err = errors.Join(p.err, writeErr, log.Close())
	}()
	return nil
}

func connectorNATComponentArguments(component, scenario string) []string {
	args := []string{"setpriv", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--reuid=10001", "--regid=10001", "--clear-groups",
		"env", "SSL_CERT_FILE=/lab/roots.pem",
		"daemon.test", "-test.v", "-test.run=^TestIntegrationConnectorNATComponent$", "-test.timeout=4m", "-tnl-test-tier=integration", "-tnl-connector-nat-dir=/lab", "-tnl-connector-nat-component=" + component}
	if component == "infra" {
		args = append(args, "-tnl-test-postgres-url=postgres://postgres:disposable-control-only@localhost/postgres?host=/var/run/postgresql&sslmode=disable")
	}
	return append(args, "-tnl-connector-nat-scenario="+scenario)
}

func (h *connectorNATLab) join(ctx context.Context, name string) error {
	p := h.processes[name]
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		if p.err != nil {
			return fmt.Errorf("%s failed: %w (see %s)", name, p.err, filepath.Join(h.results, name+".log"))
		}
		return nil
	}
}

func (h *connectorNATLab) await(ctx context.Context, name string) error {
	return h.awaitFile(ctx, name, true)
}

func (h *connectorNATLab) awaitFile(ctx context.Context, name string, checkProcesses bool) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(h.private, name)); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		for component, p := range h.processes {
			if !checkProcesses {
				break
			}
			select {
			case <-p.done:
				if p.err != nil {
					return fmt.Errorf("%s stopped before %s: %w (see %s)", component, name, p.err, h.results)
				}
				if component == "infra" || component == "publisher" || component == "connector" || component == "ingress-a" {
					return fmt.Errorf("%s stopped unexpectedly before %s (see %s)", component, name, h.results)
				}
			default:
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for %s: %w", name, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (h *connectorNATLab) drive(ctx context.Context) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	next := 0
	for {
		path := filepath.Join(h.private, fmt.Sprintf("network-%d.request", next))
		data, err := os.ReadFile(path)
		if err == nil {
			var action string
			if err := json.Unmarshal(data, &action); err != nil {
				return err
			}
			if err := h.action(ctx, action); err != nil {
				return err
			}
			if err := h.write(fmt.Sprintf("network-%d.done", next), true); err != nil {
				return err
			}
			next++
		} else if !os.IsNotExist(err) {
			return err
		}
		for name, p := range h.processes {
			select {
			case <-p.done:
				if p.err != nil {
					return fmt.Errorf("%s failed: %w (see %s)", name, p.err, h.results)
				}
				if name == "connector" {
					return nil
				}
				if name == "infra" || name == "publisher" || name == "ingress-a" {
					return fmt.Errorf("%s stopped before the application completed (see %s)", name, h.results)
				}
			default:
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (h *connectorNATLab) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	var failures []error
	if h.processes["connector"] != nil {
		// restore test-owned blackholes before terminal handshakes. a failed
		// assertion must not turn an intentionally fenced relay into spurious
		// cleanup failures, nor remove the topology before its owners join.
		failures = append(failures, h.action(ctx, "relay-restore"))
		if h.testCase.Exercise == "regional" {
			failures = append(failures, h.action(ctx, "regional-clear"))
		}
	}
	// application clients and connector have already joined on success. stop
	// markers also make partial startup and cancellation follow the same order.
	for _, name := range []string{"connector", "ingress-a", "publisher", "infra", "probe"} {
		if p := h.processes[name]; p != nil {
			if err := h.write(name+".stop", true); err != nil {
				failures = append(failures, err)
			}
			joined, stop := context.WithTimeout(ctx, 15*time.Second)
			failures = append(failures, h.join(joined, name))
			// killing the host's docker-exec client is not a runtime join. the
			// component writes this only after its go test cleanups have finished.
			select {
			case <-p.done:
				failures = append(failures, h.awaitFile(joined, name+".joined", false))
			default:
			}
			stop()
		}
	}
	for _, service := range []string{"connector", "publisher", "router-a", "router-b", "outer"} {
		output, err := h.exec(ctx, service, "sh", "-c", connectorNATDiagnosticScript())
		if err != nil {
			output += "\n" + err.Error() + "\n"
		}
		failures = append(failures, os.WriteFile(filepath.Join(h.results, service+"-network.log"), []byte(output), 0o600))
	}
	for _, name := range []string{"scenario.json", "timeline.json", "connector.connectivity", "publisher.connectivity", "publisher.transports", "ingress.admission", "ingress.source", "ingress-a.connectivity", "regional.json", "topology-preflight-connector.json", "topology-preflight-publisher.json"} {
		data, err := os.ReadFile(filepath.Join(h.private, name))
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(h.results, name), data, 0o600)
		}
		failures = append(failures, err)
	}
	// /lab is root-owned and sticky, like /tmp. remove only files created by
	// the unprivileged fixture uid; host-owned coordination is removed outside.
	if len(h.processes) != 0 {
		_, err := h.exec(ctx, "infra", "setpriv", "--bounding-set=-all", "--reuid=10001", "--regid=10001", "--clear-groups", "find", "/lab", "-mindepth", "1", "-uid", "10001", "-delete")
		failures = append(failures, err)
	}
	if h.privateChowned {
		// a linux runner cannot unlink a root-owned entry in sticky /tmp.
		// restore the caller's ownership only after native owners have joined.
		restore, stopRestore := context.WithTimeout(context.Background(), 15*time.Second)
		_, err := h.exec(restore, "infra", "chown", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "/lab")
		stopRestore()
		failures = append(failures, err)
	}
	removal, stopRemoval := context.WithTimeout(context.Background(), 30*time.Second)
	defer stopRemoval()
	_, err := h.compose(removal, "down", "--volumes", "--remove-orphans", "--timeout", "10")
	failures = append(failures, err)
	fmt.Println("connector NAT evidence:", h.results)
	return errors.Join(failures...)
}

func connectorNATDiagnosticScript() string {
	var script strings.Builder
	for _, command := range []string{"ip -br address", "ip route", "ip rule", "ip -6 route", "ip -6 neigh", "nft list ruleset", "conntrack -L -p udp", "tc -s qdisc show"} {
		fmt.Fprintf(&script, "printf '%%s\\n' '$ %s'\n%s || printf 'exit=%%s\\n' \"$?\"\n", command, command)
	}
	return script.String()
}
