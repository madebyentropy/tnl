package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// both relays have dual-stack listeners on different ports at the transit
// address. leave the other Docker networks out of host resolution.
func (h *connectorNATLab) familyHosts() string {
	names := "control.nat.integration.test relay-a.private.integration.test process.relay-a.private.integration.test relay-b.private.integration.test process.relay-b.private.integration.test"
	return fmt.Sprintf("\n%s.0.10 %s\nfd42:%s:0::10 %s\n", h.prefix, names, strings.Split(h.prefix, ".")[1], names)
}

func (h *connectorNATLab) prepareFamilies(ctx context.Context) error {
	segment := strings.Split(h.prefix, ".")[1]
	if err := h.script(ctx, "infra", fmt.Sprintf(`dev=%s
ip -6 address add fd42:%s:0::10/64 dev "$dev" nodad
ip -6 route add fd42:%s:1::/64 via fd42:%s:0::2
ip -6 route add fd42:%s:2::/64 via fd42:%s:0::3
`, connectorNATInterface(h.prefix+".0.10"), segment, segment, segment, segment, segment)); err != nil {
		return err
	}
	for index, router := range []string{"router-a", "router-b"} {
		// count only large packets so consent checks and STUN cannot stand
		// in for the multi-packet application echoes. count after both cuts.
		if err := h.nft(ctx, router, fmt.Sprintf(`table inet paths {
 counter v4_out { }
 counter v4_in { }
 counter v6_out { }
 counter v6_in { }
 counter relay4 { }
 counter relay6 { }
 chain observe {
  type filter hook forward priority 10; policy accept;
  meta length < 512 return
  ip daddr %[1]s.0.%[2]d meta l4proto udp counter name v4_out
  ip saddr %[1]s.0.%[2]d meta l4proto udp counter name v4_in
  ip6 daddr fd42:%[3]s:%[4]d::10 meta l4proto udp counter name v6_out
  ip6 saddr fd42:%[3]s:%[4]d::10 meta l4proto udp counter name v6_in
  ip daddr %[1]s.0.10 meta l4proto { udp, tcp } th dport { 8443, 8445 } counter name relay4
  ip6 daddr fd42:%[3]s:0::10 meta l4proto { udp, tcp } th dport { 8443, 8445 } counter name relay6
 }
}
`, h.prefix, 3-index, segment, 2-index)); err != nil {
			return err
		}
	}
	if err := h.familyFence(ctx, "relay-restore"); err != nil {
		return err
	}
	for index, endpoint := range []string{"connector", "publisher"} {
		initial := "dual"
		if h.testCase.Fault == "both" || h.testCase.Fault == endpoint {
			initial = "v4"
		}
		if err := h.setFamily(ctx, endpoint, index, initial); err != nil {
			return err
		}
	}
	return nil
}

func (h *connectorNATLab) familyFence(ctx context.Context, action string) error {
	segment := strings.Split(h.prefix, ".")[1]
	for index, router := range []string{"router-a", "router-b"} {
		rules := "flush chain inet fence faults\n"
		switch action {
		case "startup-block":
			rules += fmt.Sprintf(`add rule inet fence faults ip daddr %[1]s.0.%[2]d meta l4proto udp counter drop
add rule inet fence faults ip saddr %[1]s.0.%[2]d meta l4proto udp counter drop
add rule inet fence faults ip6 daddr fd42:%[3]s:%[4]d::10 meta l4proto udp counter drop
add rule inet fence faults ip6 saddr fd42:%[3]s:%[4]d::10 meta l4proto udp counter drop
`, h.prefix, 3-index, segment, 2-index)
		case "direct-only":
			rules += `add rule inet fence faults meta l4proto { tcp, udp } th dport { 8443, 8445 } counter drop
add rule inet fence faults meta l4proto { tcp, udp } th sport { 8443, 8445 } counter drop
`
		case "relay-restore":
		default:
			return fmt.Errorf("invalid family fence %q", action)
		}
		rules += fmt.Sprintf("add rule inet fence faults ip6 daddr fd42:%s:0::10 tcp dport { 9443, 8443, 8445 } accept\n", segment)
		if err := h.nft(ctx, router, rules); err != nil {
			return err
		}
	}
	return nil
}

// remove a family by withdrawing its default route. a broken family keeps
// its addresses and routes but silently loses peer packets on the router.
func (h *connectorNATLab) familyAction(ctx context.Context, action string) error {
	side, state, ok := strings.Cut(action, ":")
	if !ok || (side != "connector" && side != "publisher" && side != "both") {
		return fmt.Errorf("invalid family action %q", action)
	}
	// change both namespaces together. the next application exchange waits
	// for both route updates, even if one failed.
	var changes sync.WaitGroup
	var failures [2]error
	for index, endpoint := range []string{"connector", "publisher"} {
		if side == "both" || side == endpoint {
			changes.Go(func() { failures[index] = h.setFamily(ctx, endpoint, index, state) })
		}
	}
	changes.Wait()
	return errors.Join(failures[:]...)
}

func (h *connectorNATLab) setFamily(ctx context.Context, side string, index int, state string) error {
	segment := strings.Split(h.prefix, ".")[1]
	dev := connectorNATInterface(fmt.Sprintf("%s.%d.10", h.prefix, index+1))
	peer4 := h.prefix + ".0." + strconv.Itoa(3-index)
	peer6 := fmt.Sprintf("fd42:%s:%d::10", segment, 2-index)
	lan6 := fmt.Sprintf("fd42:%s:%d::", segment, index+1)
	rules := "flush chain inet fence topology\n"
	block := func(family, address string) {
		for _, field := range []string{"saddr", "daddr"} {
			rules += fmt.Sprintf("add rule inet fence topology %s %s %s meta l4proto udp counter name fault_drop drop\n", family, field, address)
		}
	}
	switch state {
	case "dual":
	case "overlap":
		// let pooled control connections reconnect on the new network
		// before withdrawing the IPv4 default route.
		rules += "add rule inet fence topology meta nfproto ipv4 meta l4proto tcp counter reject with tcp reset\n"
	case "v4", "broken-v6":
		block("ip6", peer6)
	case "v6", "broken-v4":
		block("ip", peer4)
	case "gap-to-v4":
		// let the kernel restore forwarding while the application is blocked
		// waiting for its first reply. neither endpoint needs a recovery timer.
		rules += `add set inet fence offline { type inet_proto; flags timeout; }
add element inet fence offline { tcp timeout 2s, udp timeout 2s }
add rule inet fence topology meta nfproto ipv6 meta l4proto tcp counter reject with tcp reset
add rule inet fence topology meta l4proto @offline counter name fault_drop drop
add rule inet fence topology meta nfproto ipv6 counter drop
`
	default:
		return fmt.Errorf("unknown peer family %q", state)
	}
	if err := h.nft(ctx, []string{"router-a", "router-b"}[index], rules); err != nil {
		return err
	}
	script := "dev=" + dev + "\n"
	if state == "v4" {
		script += "ip -6 route replace unreachable default\nip -6 address flush dev \"$dev\" scope global\n"
	} else {
		script += fmt.Sprintf("ip -6 address replace %s10/64 dev \"$dev\" nodad\nip -6 route replace default via %s2\n", lan6, lan6)
	}
	if state == "v6" {
		script += "ip route replace unreachable default\n"
	} else {
		script += fmt.Sprintf("ip route replace default via %s.%d.2\n", h.prefix, index+1)
	}
	return h.script(ctx, side, script)
}
