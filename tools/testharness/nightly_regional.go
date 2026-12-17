package main

import (
	"context"
	"errors"
	"fmt"
)

func (h *connectorNATLab) regionalAction(ctx context.Context, action string) error {
	switch action {
	case "ingress-a-start":
		// the unused outer node has independent transit and loopback interfaces.
		if err := h.start(ctx, "ingress-a", "outer", "ingress-a"); err != nil {
			return err
		}
		return h.await(ctx, "ingress-a.ready")
	case "region-a-down":
		// isolate ingress A without cutting its local visitor socket. stop the
		// relay process as well so the surviving ingress sees a routing change.
		if err := h.nft(ctx, "outer", `table inet fence {
 counter partition { }
 chain cut {
  type filter hook input priority filter; policy accept;
  iifname != "lo" meta l4proto { tcp, udp } counter name partition drop
 }
}
`); err != nil {
			return err
		}
		if err := h.write("relay-a.stop", true); err != nil {
			return err
		}
		return h.await(ctx, "relay-a.absent")
	case "region-a-up":
		packets, err := h.routerPackets(ctx, "outer", "partition")
		if err != nil {
			return err
		}
		if packets == 0 {
			return errors.New("regional partition did not reach ingress A")
		}
		if err := h.nft(ctx, "outer", "delete table inet fence\n"); err != nil {
			return err
		}
		if err := h.write("relay-a.restart", packets); err != nil {
			return err
		}
		return h.await(ctx, "ingress-a.recovered")
	case "control-cut", "publisher-cut", "ingress-cut", "regional-clear":
		for side, router := range []string{"router-a", "router-b"} {
			rules := "flush chain inet fence topology\n"
			switch {
			case action == "control-cut":
				rules += fmt.Sprintf("add rule inet fence topology ip daddr %s.0.10 tcp dport { 9443, 9444 } counter name fault_drop drop\n", h.prefix)
			case action == "publisher-cut" && side == 1:
				rules += fmt.Sprintf("add rule inet fence topology ip daddr %s.0.10 meta l4proto { tcp, udp } th dport 8443 counter name fault_drop drop\n", h.prefix)
			case action == "ingress-cut" && side == 0:
				rules += fmt.Sprintf("add rule inet fence topology ip saddr %s.0.11 meta l4proto { tcp, udp } th sport 8444 counter name fault_drop drop\n", h.prefix)
			}
			if err := h.nft(ctx, router, rules); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New("unknown regional fault: " + action)
}
