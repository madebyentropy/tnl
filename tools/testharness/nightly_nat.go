package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// the nightly inventory is opt-in, including when the PR suites select "all".
func nightlyNATCases() []connectorNATCase {
	return []connectorNATCase{
		{Name: "nightly-postgres-handoff", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Fault: "postgres", Exercise: "handoff"},
		{Name: "nightly-connector-mtu", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, PathSelection: "prefer-direct", Exercise: "mtu"},
		{Name: "nightly-ingress-mtu", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, PathSelection: "prefer-direct", Exercise: "mtu", Ingress: true},
		{Name: "nightly-connector-ladder", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Exercise: "ladder"},
		{Name: "nightly-ingress-ladder", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Exercise: "ladder", Ingress: true},
		{Name: "nightly-connector-mixed", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Exercise: "mixed"},
		{Name: "nightly-ingress-mixed", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Exercise: "mixed", Ingress: true},
		{Name: "nightly-postgres-mixed", Connector: "easy-strict", Publisher: "easy-strict", Direct: true, Exercise: "mixed", Fault: "postgres"},
	}
}

// reuse the idle outer router and middle network for a second uplink. attach
// before publication so docker never adjusts routes during the handoff.
func (h *connectorNATLab) prepareHandoff(ctx context.Context) error {
	p := h.prefix
	if err := h.script(ctx, "connector", "ip route del default\nip -6 route del unreachable default"); err != nil {
		return err
	}
	if _, err := h.command(ctx, "", "network", "connect", "--ip", p+".3.10", h.project+"_middle", h.containers["connector"]); err != nil {
		return err
	}
	if err := h.script(ctx, "connector", fmt.Sprintf(`dev=%s
ip -6 address flush dev "$dev" scope global
ip link set dev "$dev" down
ip -6 route replace unreachable default
ip route replace default via %s.1.2
`, connectorNATInterface(p+".3.10"), p)); err != nil {
		return err
	}
	return h.nft(ctx, "outer", connectorNATRouterRules(p, "easy-strict", 2, 0))
}

// count packets at both relay addresses after translation, not just on the
// connector's local interface. control and direct traffic cannot satisfy this.
func (h *connectorNATLab) switchUplink(ctx context.Context, away bool) error {
	p := h.prefix
	old, next, gateway, source := ".3.10", ".1.10", ".1.2", ".0.2"
	if away {
		old, next, gateway, source = next, old, ".3.4", ".0.4"
	}
	if err := h.nft(ctx, "infra", fmt.Sprintf(`table inet fence {
 counter relay_a { }
 counter relay_b { }
 chain observe {
  type filter hook input priority filter; policy accept;
  ip saddr %[1]s ip daddr %[2]s.0.10 meta l4proto { tcp, udp } th dport 8443 counter name relay_a
  ip saddr %[1]s ip daddr %[2]s.0.11 meta l4proto { tcp, udp } th dport 8443 counter name relay_b
 }
}
`, p+source, p)); err != nil {
		return err
	}
	return h.script(ctx, "connector", fmt.Sprintf(`old=%s
next=%s
ip link set dev "$old" down
ip link set dev "$next" up
ip route replace default via %s dev "$next" src %s
`, connectorNATInterface(p+old), connectorNATInterface(p+next), p+gateway, p+next))
}

func (h *connectorNATLab) checkHandoff(ctx context.Context, action string) error {
	stats, err := h.exec(ctx, "infra", "nft", "-j", "list", "table", "inet", "fence")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(h.results, action+".json"), []byte(stats), 0o600); err != nil {
		return err
	}
	for _, name := range []string{"relay_a", "relay_b"} {
		packets, err := h.routerPackets(ctx, "infra", name)
		if err != nil {
			return err
		}
		if packets == 0 {
			return fmt.Errorf("new uplink did not reach %s", name)
		}
	}
	return h.nft(ctx, "infra", "delete table inet fence\n")
}

func (h *connectorNATLab) nightlyAction(ctx context.Context, action string) error {
	switch h.testCase.Exercise {
	case "handoff":
		switch action {
		case "uplink-away", "uplink-home":
			return h.switchUplink(ctx, action == "uplink-away")
		case "uplink-away-check", "uplink-home-check":
			return h.checkHandoff(ctx, action)
		}
	case "mtu":
		// withhold large IP packets silently in the forwarding path. the
		// topology chain remains installed when the relay fences change.
		rules := "flush chain inet fence topology\n"
		switch action {
		case "mtu-up", "mtu-down":
			field := "daddr"
			if action == "mtu-down" {
				field = "saddr"
			}
			rules += fmt.Sprintf("add rule inet fence topology ip %s %s.0.3 meta l4proto udp ip length > 1280 counter name fault_drop drop\n", field, h.prefix)
		case "mtu-clear":
		default:
			return errors.New("unknown MTU action")
		}
		return h.nft(ctx, "router-a", rules)
	case "ladder", "mixed":
		name, check := strings.CutPrefix(action, "check-")
		for index, step := range h.testCase.Trace.Steps {
			if name == fmt.Sprintf("step-%d", index) {
				return h.shapePeer(ctx, name, step, check)
			}
		}
	}
	return errors.New("unknown nightly network action: " + action)
}

// these are stress inputs, not measured ISP characteristics. each direction
// gets one queue on its sending router. rates are in kbit/s, times in ms.
type networkCondition struct {
	Name                       string
	Up, Down, Delay, Jitter    int
	LossPercent                float64
	BurstPackets, QueuePackets int
}

var nightlyConditions = []networkCondition{
	{"healthy", 100000, 100000, 2, 0, 0, 1, 64},
	{"home", 10000, 100000, 8, 2, 0.1, 2, 64},
	{"busy-wifi", 5000, 25000, 20, 8, 1, 6, 96},
	{"weak-cell", 2000, 8000, 45, 15, 2, 8, 64},
	{"slow-upload", 512, 12000, 60, 10, 0.5, 4, 32},
	{"slow-download", 12000, 512, 60, 10, 0.5, 4, 32},
	{"congested-cell", 750, 1500, 150, 40, 5, 12, 64},
	{"satellite", 3000, 25000, 300, 40, 1.5, 6, 128},
	{"edge", 384, 800, 225, 60, 8, 20, 48},
}

func (h *connectorNATLab) shapePeer(ctx context.Context, name string, c networkStep, check bool) error {
	// in the bad state all packets drop. choose the exit probability from
	// mean burst length and entry probability from steady-state loss.
	exit := 100 / float64(c.BurstPackets)
	enter := exit * c.LossPercent / (100 - c.LossPercent)
	for side, router := range []string{"router-a", "router-b"} {
		dev := connectorNATInterface(fmt.Sprintf("%s.0.%d", h.prefix, side+2))
		if check {
			stats, err := h.exec(ctx, router, "sh", "-eu", "-c", `dev=`+dev+`
tc -j -s qdisc show dev "$dev"`)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(h.results, name+"-"+router+".json"), []byte(stats), 0o600); err != nil {
				return err
			}
			if err := verifyPeerQueue(stats, c.Seeds[side]); err != nil {
				return fmt.Errorf("%s %s: %w", c.Name, router, err)
			}
			continue
		}
		rate := []int{c.Up, c.Down}[side]
		// resetting the queue between windows gives each its own counters.
		// only peer UDP enters band 3. leave control and both relays available.
		shape := fmt.Sprintf("limit %d delay %dms %dms loss gemodel %.6f%% %.6f%% 100%% 0%% rate %dkbit seed %d", c.QueuePackets, c.Delay, c.Jitter, enter, exit, rate, c.Seeds[side])
		script := "dev=" + dev + "\n" + netemQueue(shape) + fmt.Sprintf(`tc filter replace dev "$dev" protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff match ip dst %s.0.%d/32 flowid 1:3
`, h.prefix, 3-side)
		if err := h.script(ctx, router, script); err != nil {
			return err
		}
	}
	return nil
}

func verifyPeerQueue(stats string, seed uint32) error {
	var queues []struct {
		Kind, Handle   string
		Packets, Drops uint64
		Options        struct{ Seed uint32 }
	}
	if err := json.Unmarshal([]byte(stats), &queues); err != nil {
		return err
	}
	for _, queue := range queues {
		if queue.Kind == "netem" && queue.Handle == "30:" && (queue.Packets > 0 || queue.Drops > 0) {
			if queue.Options.Seed != seed {
				return fmt.Errorf("netem seed = %d, want %d; check Linux kernel seed support", queue.Options.Seed, seed)
			}
			return nil
		}
	}
	return errors.New("no peer traffic encountered the configured netem queue")
}
