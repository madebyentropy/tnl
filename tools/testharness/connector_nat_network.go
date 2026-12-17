package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// reserve a disjoint part of the selected /16 before creating any lab network.
// docker's IPAM makes this claim atomic across concurrent lab invocations.
func (h *connectorNATLab) reservePrefix(ctx context.Context, start int) (string, error) {
	listed, err := h.command(ctx, "", "network", "ls", "--quiet")
	if err != nil {
		return "", err
	}
	var occupied []netip.Prefix
	if ids := strings.Fields(listed); len(ids) != 0 {
		inspected, err := h.command(ctx, "", append([]string{"network", "inspect"}, ids...)...)
		if err != nil {
			return "", err
		}
		var networks []struct {
			IPAM struct{ Config []struct{ Subnet string } }
		}
		if err := json.Unmarshal([]byte(inspected), &networks); err != nil {
			return "", err
		}
		for _, network := range networks {
			for _, config := range network.IPAM.Config {
				if prefix, err := netip.ParsePrefix(config.Subnet); err == nil {
					occupied = append(occupied, prefix)
				}
			}
		}
	}
	for offset := range 150 {
		segment := 80 + (start+offset)%150
		ipv4 := netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", segment))
		ipv6 := netip.MustParsePrefix(fmt.Sprintf("fd42:%d::/32", segment))
		available := true
		for _, prefix := range occupied {
			available = available && !prefix.Overlaps(ipv4) && !prefix.Overlaps(ipv6)
		}
		if !available {
			continue
		}
		prefix := fmt.Sprintf("10.%d", segment)
		lease, err := h.command(ctx, "", "network", "create", "--internal", "--subnet", prefix+".255.240/28", "--label", "tnl.connector-nat.owner="+h.project, h.project+"-prefix")
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "pool overlaps") {
				// retry allocation only, before preflight or native work starts.
				continue
			}
			return "", err
		}
		h.prefix = prefix
		return strings.TrimSpace(lease), nil
	}
	return "", errors.New("no free connector NAT lab address block")
}

func connectorNATProfileValid(profile string) bool {
	switch profile {
	case "open", "easy-strict", "easy-address", "hard-address", "hard-endpoint", "relay-only", "udp-blocked":
		return true
	}
	return false
}

// a bijective port transform gives each native udp socket its own mapping,
// independent of destination and without relying on port preservation.
// easy-address additionally translates new remote tuples; merely accepting them
// in the filter would leave linux without a reverse translation.
func connectorNATRules(prefix, profile string, side, revision int) (string, error) {
	if !connectorNATProfileValid(profile) || (side != 0 && side != 1) || revision < 0 || revision > 1 {
		return "", errors.New("invalid connector NAT profile, side, or revision")
	}
	return connectorNATRouterRules(prefix, profile, side, revision), nil
}

func connectorNATRouterRules(prefix, profile string, side, revision int) string {
	lan := fmt.Sprintf("%s.%d.10", prefix, side+1)
	wan := fmt.Sprintf("%s.0.%d", prefix, side+2)
	translation := 0x4000 + revision*0x2000
	var nat, filter strings.Builder
	filter.WriteString(`
table inet fence {
 counter peer_out { }
 counter peer_in { }
 counter peer6_out { }
 counter peer6_in { }
 counter relay_tcp { }
 counter udp_blocked { }
 counter fault_drop { }
 set contacted { type ipv4_addr; flags dynamic,timeout; timeout 15s; }
 set endpoints { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 15s; }
 chain admission {
  type filter hook prerouting priority raw; policy accept;
`)
	if profile == "easy-address" {
		fmt.Fprintf(&filter, "  ip daddr %s meta l4proto udp ip saddr != @contacted counter drop\n", wan)
	} else if profile != "open" {
		fmt.Fprintf(&filter, "  ip daddr %s meta l4proto udp ip saddr . udp sport != @endpoints counter drop\n", wan)
	}
	fmt.Fprintf(&filter, `
 }
 chain topology { }
 chain faults { }
 chain forward {
  type filter hook forward priority 0; policy drop;
  jump topology
  jump faults
  ip saddr %s ip daddr { %s.0.2, %s.0.3, %s.0.4 } meta l4proto udp counter name peer_out
  ip daddr %s ip saddr { %s.0.2, %s.0.3, %s.0.4 } meta l4proto udp counter name peer_in
`, lan, prefix, prefix, prefix, lan, prefix, prefix, prefix)
	fmt.Fprintf(&filter, "  ip saddr %s ip daddr { %s.0.10, %s.0.11 } tcp dport { 8443, 8444 } counter name relay_tcp\n", lan, prefix, prefix)
	segment := strings.Split(prefix, ".")[1]
	fmt.Fprintf(&filter, "  ip6 saddr fd42:%s:%d::10 meta l4proto udp counter name peer_out counter name peer6_out\n  ip6 daddr fd42:%s:%d::10 meta l4proto udp counter name peer_in counter name peer6_in\n", segment, side+1, segment, side+1)
	fmt.Fprintf(&filter, "  ip6 saddr fd42:%s:%d::10 meta l4proto udp counter accept\n", segment, side+1)
	if profile == "udp-blocked" {
		// this rule must precede any infrastructure udp allowance.
		filter.Reset()
		fmt.Fprintf(&filter, `
table inet fence {
 counter peer_out { }
 counter peer_in { }
 counter peer6_out { }
 counter peer6_in { }
 counter relay_tcp { }
 counter udp_blocked { }
 counter fault_drop { }
 chain topology { }
 chain faults { }
 chain forward {
  type filter hook forward priority 0; policy drop;
  jump topology
  jump faults
  meta l4proto udp counter name udp_blocked drop
`)
		fmt.Fprintf(&filter, "  ip saddr %s ip daddr { %s.0.10, %s.0.11 } tcp dport { 8443, 8444 } counter name relay_tcp\n", lan, prefix, prefix)
	}
	if profile == "relay-only" {
		fmt.Fprintf(&filter, "  ip saddr %s meta l4proto udp ip daddr != { %s.0.10, %s.0.11 } counter drop\n", lan, prefix, prefix)
		fmt.Fprintf(&filter, "  meta l4proto udp ip saddr != %s ip saddr != { %s.0.10, %s.0.11 } counter drop\n", lan, prefix, prefix)
	}
	if profile != "udp-blocked" {
		fmt.Fprintf(&filter, "  ip saddr %s ip daddr %s.0.0/24 meta l4proto udp update @contacted { ip daddr } update @endpoints { ip daddr . udp dport } counter accept\n", lan, prefix)
	}
	fmt.Fprintf(&filter, `  ct state established,related counter accept
  ip saddr %s ip daddr %s.0.0/24 meta l4proto tcp counter accept
`, lan, prefix)
	if profile == "open" {
		fmt.Fprintf(&filter, "  ip daddr %s meta l4proto udp counter accept\n", lan)
	}
	if profile == "easy-address" {
		fmt.Fprintf(&filter, "  ip daddr %s ip saddr @contacted meta l4proto udp counter accept\n", lan)
	}
	filter.WriteString("  counter drop\n }\n")
	if profile == "easy-strict" {
		// after a conntrack flush a previously contacted peer can send first.
		// mapped replies go through forward. drop unmapped UDP here before
		// Linux confirms a router-local flow that occupies the next SNAT tuple.
		fmt.Fprintf(&filter, ` counter unmapped_udp { }
 chain unmapped {
  type filter hook input priority filter; policy accept;
  ip daddr %s meta l4proto udp counter name unmapped_udp drop
 }
`, wan)
	}
	filter.WriteString("}\n")
	fmt.Fprintf(&nat, "table ip translation {\n chain prerouting { type nat hook prerouting priority dstnat;\n")
	if profile == "open" || profile == "easy-address" {
		fmt.Fprintf(&nat, "  ip daddr %s meta l4proto udp counter dnat to %s\n", wan, lan)
	}
	nat.WriteString(" }\n chain postrouting { type nat hook postrouting priority srcnat;\n")
	switch profile {
	case "easy-strict", "relay-only", "udp-blocked":
		fmt.Fprintf(&nat, "  ip saddr %s meta l4proto udp counter snat to %s:(udp sport ^ 0x%x)\n", lan, wan, translation)
	case "hard-address", "hard-endpoint":
		for index, host := range []int{10, 11, 12} {
			if profile == "hard-endpoint" {
				// use destination-port parity for the finite endpoint-dependent
				// profile. old nftables supports packet/constant bitwise operations,
				// not combining two packet fields in a source translation.
				fmt.Fprintf(&nat, "  ip saddr %s ip daddr %s.0.%d meta l4proto udp udp dport & 1 == 0 counter snat to %s:(udp sport ^ 0x%x)\n", lan, prefix, host, wan, 0x5000+index*0x1000)
				fmt.Fprintf(&nat, "  ip saddr %s ip daddr %s.0.%d meta l4proto udp counter snat to %s:(udp sport ^ 0x%x)\n", lan, prefix, host, wan, 0x1000+index*0x1000)
				continue
			}
			fmt.Fprintf(&nat, "  ip saddr %s ip daddr %s.0.%d meta l4proto udp counter snat to %s:(udp sport ^ 0x%x)\n", lan, prefix, host, wan, 0x1000+index*0x1000)
		}
		if profile == "hard-endpoint" {
			fmt.Fprintf(&nat, "  ip saddr %s meta l4proto udp udp dport & 1 == 0 counter snat to %s:(udp sport ^ 0x3000)\n", lan, wan)
			fmt.Fprintf(&nat, "  ip saddr %s meta l4proto udp counter snat to %s:(udp sport ^ 0x7000)\n", lan, wan)
		} else {
			fmt.Fprintf(&nat, "  ip saddr %s meta l4proto udp counter snat to %s:(udp sport ^ 0x7000)\n", lan, wan)
		}
	}
	fmt.Fprintf(&nat, "  ip saddr %s counter snat to %s\n }\n}\n", lan, wan)
	return "flush ruleset\n" + filter.String() + nat.String()
}

func (h *connectorNATLab) nft(ctx context.Context, service, rules string) error {
	// rules contain only checked profiles and generated numeric addresses.
	if strings.ContainsRune(rules, '\'') {
		return errors.New("unexpected quote in NAT rules")
	}
	return h.script(ctx, service, "printf '%s' '"+rules+"' | nft -f -")
}

func connectorNATInterface(address string) string {
	return `$(ip -o -4 address show | awk '$4=="` + address + `/24" {print $2}')`
}

func (h *connectorNATLab) configure(ctx context.Context) error {
	p := h.prefix
	if _, err := h.exec(ctx, "infra", "chown", "0:0", "/lab"); err != nil {
		return err
	}
	h.privateChowned = true
	// ipv6 is enabled on docker's bridges so the ipv6 scenarios need no host
	// sysctl writes. remove global addresses and default routes first:
	// negative ipv4 profiles must have no alternative ipv6 candidate or gateway.
	// retain link-local addresses for kernel neighbor discovery and mld.
	hosts := fmt.Sprintf("\n%s.0.10 control.nat.integration.test relay-a.private.integration.test process.relay-a.private.integration.test\n%s.0.11 relay-b.private.integration.test process.relay-b.private.integration.test\n", p, p)
	if h.testCase.Exercise == "ip-family" {
		hosts = h.familyHosts()
	}
	for _, service := range []string{"infra", "connector", "publisher", "router-a", "router-b", "outer"} {
		script := `for dev in $(ip -o link show | awk -F': ' '{split($2,a,"@"); print a[1]}'); do
 if [ "$dev" != lo ]; then ip -6 address flush dev "$dev" scope global; fi
done
ip -6 route replace unreachable default
`
		if service == "infra" || service == "connector" || service == "publisher" || service == "outer" && h.testCase.Exercise == "regional" {
			script += "printf '%s' '" + hosts + "' >> /etc/hosts\n"
		}
		if service == "infra" {
			script += fmt.Sprintf("dev=%s\nip address add %s.0.11/24 dev \"$dev\"\nip address add %s.0.12/24 dev \"$dev\"\n", connectorNATInterface(p+".0.10"), p, p)
		}
		side := 0
		if service == "publisher" || service == "router-b" {
			side = 1
		}
		// a private candidate must not be routed through docker's bridge gateway
		// or the other router. the only permitted transit is the lab wan.
		if service == "connector" || service == "publisher" {
			script += fmt.Sprintf("ip route replace default via %s.%d.2\nip route add unreachable %s.%d.0/24\n", p, side+1, p, 2-side)
		}
		if service == "router-a" || service == "router-b" {
			profile := h.testCase.Connector
			if side == 1 {
				profile = h.testCase.Publisher
			}
			rules, err := connectorNATRules(p, profile, side, 0)
			if err != nil {
				return err
			}
			script += "nft -f - <<'TNL_NAT_RULES'\n" + rules + "TNL_NAT_RULES\n"
		}
		if err := h.script(ctx, service, script); err != nil {
			return err
		}
	}
	return nil
}

func (h *connectorNATLab) routerPackets(ctx context.Context, router, name string) (uint64, error) {
	output, err := h.exec(ctx, router, "nft", "-j", "list", "counter", "inet", "fence", name)
	if err != nil {
		return 0, err
	}
	var counters struct {
		NFTables []struct {
			Counter *struct {
				Name    string
				Packets uint64
			}
		}
	}
	if err := json.Unmarshal([]byte(output), &counters); err != nil {
		return 0, err
	}
	for _, entry := range counters.NFTables {
		if entry.Counter != nil && entry.Counter.Name == name {
			return entry.Counter.Packets, nil
		}
	}
	return 0, fmt.Errorf("%s missing packet counter %s", router, name)
}

// replace through a different handle to discard old filters and queue counters.
func netemQueue(shape string) string {
	return fmt.Sprintf(`tc qdisc replace dev "$dev" root handle 99: pfifo
tc qdisc replace dev "$dev" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
tc qdisc replace dev "$dev" parent 1:3 handle 30: netem %s
`, shape)
}

func (h *connectorNATLab) action(ctx context.Context, action string) error {
	switch action {
	case "block", "restore":
		rules := "flush chain inet fence faults\n"
		if action == "block" {
			rules += fmt.Sprintf("add rule inet fence faults ip daddr %s.0.3 meta l4proto udp counter name fault_drop drop\nadd rule inet fence faults ip saddr %s.0.3 meta l4proto udp counter name fault_drop drop\n", h.prefix, h.prefix)
		} else {
			drops, err := h.routerPackets(ctx, "router-a", "fault_drop")
			if err != nil {
				return err
			}
			if drops == 0 {
				return errors.New("direct-loss fault did not drop any real peer packets")
			}
		}
		return h.nft(ctx, "router-a", rules)
	case "mapping":
		rules, err := connectorNATRules(h.prefix, h.testCase.Connector, 0, 1)
		if err != nil {
			return err
		}
		if err := h.nft(ctx, "router-a", rules); err != nil {
			return err
		}
		fallthrough
	case "conntrack":
		_, err := h.exec(ctx, "router-a", "conntrack", "-F")
		return err
	case "startup-block", "direct-only", "relay-restore", "relay-a-only", "relay-b-only":
		if h.testCase.Exercise == "ip-family" {
			return h.familyFence(ctx, action)
		}
		ports := "8443"
		if h.testCase.Ingress {
			ports = "{ 8443, 8444 }"
		}
		for side, router := range []string{"router-a", "router-b"} {
			lan := fmt.Sprintf("%s.%d.10", h.prefix, side+1)
			rules := "flush chain inet fence faults\n"
			if action == "direct-only" {
				rules += fmt.Sprintf("add rule inet fence faults ip daddr { %s.0.10, %s.0.11 } meta l4proto { udp, tcp } th dport %s counter drop\nadd rule inet fence faults ip saddr { %s.0.10, %s.0.11 } meta l4proto { udp, tcp } th sport %s counter drop\n", h.prefix, h.prefix, ports, h.prefix, h.prefix, ports)
			}
			if action == "startup-block" || action == "relay-a-only" || action == "relay-b-only" {
				rules += fmt.Sprintf("add rule inet fence faults ip saddr %s ip daddr != { %s.0.10, %s.0.11 } meta l4proto udp counter drop\nadd rule inet fence faults ip daddr %s ip saddr != { %s.0.10, %s.0.11 } meta l4proto udp counter drop\n", lan, h.prefix, h.prefix, lan, h.prefix, h.prefix)
				rules += "add rule inet fence faults meta nfproto ipv6 meta l4proto udp counter drop\n"
			}
			if action == "relay-a-only" || action == "relay-b-only" {
				blocked := 11
				if action == "relay-b-only" {
					blocked = 10
				}
				rules += fmt.Sprintf("add rule inet fence faults ip daddr %s.0.%d meta l4proto { udp, tcp } th dport %s counter name fault_drop drop\nadd rule inet fence faults ip saddr %s.0.%d meta l4proto { udp, tcp } th sport %s counter name fault_drop drop\n", h.prefix, blocked, ports, h.prefix, blocked, ports)
			}
			if err := h.nft(ctx, router, rules); err != nil {
				return err
			}
		}
		if h.testCase.Topology == "lan" && (action == "startup-block" || h.lanBlocked) {
			for side, service := range []string{"connector", "publisher"} {
				address := h.prefix + ".1.10"
				if side == 1 {
					address = h.prefix + ".1.20"
				}
				script := fmt.Sprintf("dev=%s\n", connectorNATInterface(address))
				if action == "startup-block" {
					// ingress loss occurs after the other namespace's sendmsg has
					// completed. local OUTPUT drops would inject EPERM instead.
					script += fmt.Sprintf(`printf '%%s\n' "table netdev lan_fence {
 chain ingress {
  type filter hook ingress device \"$dev\" priority -500; policy accept;
  ip saddr %s.1.0/24 meta l4proto udp counter drop
  ether type ip6 meta l4proto udp counter drop
 }
}" | nft -f -
`, h.prefix)
				} else {
					script += "nft delete table netdev lan_fence\n"
				}
				if err := h.script(ctx, service, script); err != nil {
					return err
				}
			}
			h.lanBlocked = action == "startup-block"
		}
		return nil
	case "impairment":
		return h.script(ctx, "router-a", fmt.Sprintf("dev=%s\ntc qdisc replace dev \"$dev\" root netem delay 15ms 2ms loss 1%% reorder 2%% 50%%\nip link set dev \"$dev\" mtu 1280", connectorNATInterface(h.prefix+".0.2")))
	case "quality-delay", "quality-loss", "quality-recover", "quality-clear":
		for side, router := range []string{"router-a", "router-b"} {
			address := fmt.Sprintf("%s.0.%d", h.prefix, side+2)
			script := fmt.Sprintf("dev=%s\n", connectorNATInterface(address))
			if action == "quality-clear" {
				script += "tc qdisc del dev \"$dev\" root\n"
			} else {
				peer := fmt.Sprintf("%s.0.%d/32", h.prefix, 3-side)
				shape := "delay 120ms 10ms"
				if action == "quality-loss" {
					shape = "delay 40ms 15ms loss 5%"
				}
				if action == "quality-recover" {
					shape = "delay 100ms"
				}
				script += netemQueue(shape)
				destinations := []string{peer}
				priority := 1
				if action == "quality-loss" {
					// isolate packet quality from consent expiration. the fixed
					// ipv4 header puts STUN's magic cookie at byte 32.
					script += fmt.Sprintf("tc filter replace dev \"$dev\" protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff match ip dst %s match u32 0x2112a442 0xffffffff at 32 flowid 1:1\n", peer)
					priority = 2
				}
				if action == "quality-recover" {
					destinations = []string{h.prefix + ".0.10/32", h.prefix + ".0.11/32"}
				}
				for index, destination := range destinations {
					script += fmt.Sprintf("tc filter replace dev \"$dev\" protocol ip parent 1: prio %d u32 match ip protocol 17 0xff match ip dst %s flowid 1:3\n", index+priority, destination)
				}
			}
			if err := h.script(ctx, router, script); err != nil {
				return err
			}
		}
		return nil
	case "evidence":
		return h.evidence(ctx)
	default:
		if h.testCase.Exercise != "" {
			return h.nightlyAction(ctx, action)
		}
		return fmt.Errorf("unknown connector NAT action %q", action)
	}
}

func (h *connectorNATLab) evidence(ctx context.Context) error {
	for _, router := range []string{"router-a", "router-b"} {
		output, err := h.exec(ctx, router, "nft", "-j", "list", "ruleset")
		if err != nil {
			return err
		}
		if !json.Valid([]byte(output)) {
			return fmt.Errorf("%s produced invalid nftables JSON", router)
		}
		path := filepath.Join(h.private, router+"-counters.json")
		if err := os.WriteFile(path+".tmp", []byte(output), 0o644); err != nil {
			return err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(h.results, router+"-counters.json"), []byte(output), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (h *connectorNATLab) topology(ctx context.Context) error {
	p := h.prefix
	switch h.testCase.Topology {
	case "":
		return nil
	case "lan":
		if _, err := h.exec(ctx, "publisher", "ip", "route", "del", "unreachable", p+".1.0/24"); err != nil {
			return err
		}
		id, err := h.compose(ctx, "ps", "-q", "publisher")
		if err != nil {
			return err
		}
		// docker updates its gateway when attaching a second network. remove the
		// deliberate lab defaults first, then restore them after that handoff.
		if err := h.script(ctx, "publisher", "ip route del default\nip -6 route del unreachable default"); err != nil {
			return err
		}
		if _, err := h.command(ctx, "", "network", "connect", "--ip", p+".1.20", h.project+"_connector", strings.TrimSpace(id)); err != nil {
			return err
		}
		return h.script(ctx, "publisher", fmt.Sprintf("ip route replace default via %s.2.2\nip -6 route replace unreachable default\ndev=%s\nip -6 address flush dev \"$dev\" scope global", p, connectorNATInterface(p+".1.20")))
	case "ipv6", "ipv6-blackhole":
		for side, endpoint := range []string{"connector", "publisher"} {
			router := []string{"router-a", "router-b"}[side]
			subnet := strconv.Itoa(side + 1)
			if err := h.script(ctx, endpoint, fmt.Sprintf(`dev=%s
ip -6 address add fd42:%s:%s::10/64 dev "$dev" nodad
ip -6 route replace default via fd42:%s:%s::2
`, connectorNATInterface(fmt.Sprintf("%s.%d.10", p, side+1)), strings.Split(p, ".")[1], subnet, strings.Split(p, ".")[1], subnet)); err != nil {
				return err
			}
			if err := h.script(ctx, router, fmt.Sprintf(`lan=%s
wan=%s
ip -6 address add fd42:%s:%s::2/64 dev "$lan" nodad
ip -6 address add fd42:%s:0::%d/64 dev "$wan" nodad
ip -6 route add fd42:%s:%d::/64 via fd42:%s:0::%d
`, connectorNATInterface(fmt.Sprintf("%s.%d.2", p, side+1)), connectorNATInterface(fmt.Sprintf("%s.0.%d", p, side+2)), strings.Split(p, ".")[1], subnet, strings.Split(p, ".")[1], side+2, strings.Split(p, ".")[1], 2-side, strings.Split(p, ".")[1], 3-side)); err != nil {
				return err
			}
			rules := ""
			if h.testCase.Topology == "ipv6" || side == 0 {
				rules += fmt.Sprintf("add rule inet fence topology ip daddr %s.0.%d meta l4proto udp counter drop\n", p, 3-side)
			}
			if err := h.nft(ctx, router, rules); err != nil {
				return err
			}
		}
		return nil
	case "nested", "hairpin", "no-hairpin":
		sides := []int{0}
		if h.testCase.Topology != "nested" {
			sides = append(sides, 1)
		}
		var outer strings.Builder
		outer.WriteString("flush ruleset\ntable ip outer {\n chain prerouting { type nat hook prerouting priority dstnat;\n")
		for _, side := range sides {
			router := []string{"router-a", "router-b"}[side]
			if err := h.script(ctx, router, fmt.Sprintf(`dev=%s
ip address del %s.0.%d/24 dev "$dev"
ip route add %s.0.0/24 via %s.3.4
`, connectorNATInterface(fmt.Sprintf("%s.0.%d", p, side+2)), p, side+2, p, p)); err != nil {
				return err
			}
			rules, err := connectorNATRules(p, "easy-strict", side, 0)
			if err != nil {
				return err
			}
			rules = strings.ReplaceAll(rules, fmt.Sprintf("%s.0.%d", p, side+2), fmt.Sprintf("%s.3.%d", p, side+2))
			if h.testCase.Topology != "nested" {
				// exclude direct routing between the inner routers.
				rules += fmt.Sprintf("add rule inet fence topology ip daddr %s.3.0/24 counter drop\n", p)
			}
			if err := h.nft(ctx, router, rules); err != nil {
				return err
			}
			if h.testCase.Topology == "hairpin" {
				first, last := 38000^0x4000, 38999^0x4000
				if side == 1 {
					first, last = 40000^0x4000, 40999^0x4000
				}
				probePort := 10000 ^ 0x4000
				if side == 1 {
					probePort = 11000 ^ 0x4000
				}
				fmt.Fprintf(&outer, "  ip daddr %s.0.4 udp dport { %d-%d, %d } dnat to %s.3.%d\n", p, first, last, probePort, p, side+2)
			}
		}
		outer.WriteString(" }\n chain postrouting { type nat hook postrouting priority srcnat;\n")
		fmt.Fprintf(&outer, "  ip saddr %s.3.0/24 snat to %s.0.4\n }\n}\n", p, p)
		fmt.Fprintf(&outer, `table inet outer_fence {
 set endpoints { type inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 15s; }
 chain admission {
  type filter hook prerouting priority raw; policy accept;
  ip saddr != %s.3.0/24 ip daddr %s.0.4 meta l4proto udp udp dport . ip saddr . udp sport != @endpoints counter drop
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  ip saddr %s.3.0/24 meta l4proto udp update @endpoints { udp sport . ip daddr . udp dport } counter accept
  ct state established,related counter accept
  ip saddr %s.3.0/24 ip daddr %s.0.0/24 meta l4proto tcp counter accept
 }
}
`, p, p, p, p, p)
		return h.nft(ctx, "outer", outer.String())
	default:
		return fmt.Errorf("unknown connector NAT topology %q", h.testCase.Topology)
	}
}
