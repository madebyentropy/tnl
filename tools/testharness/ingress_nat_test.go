package main

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestIngressNATSelectionKeepsConnectorShards(t *testing.T) {
	all, err := selectConnectorNATCases("all", "")
	if err != nil || len(all) != 44 || !reflect.DeepEqual(all, connectorNATCases()) {
		t.Fatal("ingress selection changed the connector inventory", err)
	}
	ingress, err := selectConnectorNATCases("ingress", "")
	if err != nil || len(ingress) != 7 {
		t.Fatal("missing focused ingress compositions", ingress, err)
	}
	seen := make(map[string]bool)
	for index := 1; index <= 4; index++ {
		cases, err := selectConnectorNATCases("ingress", fmt.Sprintf("%d/4", index))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			if seen[c.Name] || !c.Ingress || !connectorNATProfileValid(c.Connector) || !connectorNATProfileValid(c.Publisher) {
				t.Fatal("duplicate or invalid ingress NAT composition", c)
			}
			seen[c.Name] = true
			focused, err := selectConnectorNATCases(c.Name, "")
			if err != nil || !reflect.DeepEqual(focused, []connectorNATCase{c}) {
				t.Fatal("focused ingress scenario cannot be selected", c.Name, err)
			}
		}
	}
	if len(seen) != len(ingress) {
		t.Fatal("ingress shards lost coverage", seen)
	}
	for _, c := range ingress {
		if c.Name == "ingress-http-default-auto" && c.PathSelection != "" {
			t.Fatal("default-auto case overrides the default mode")
		}
		if c.Fault == "postgres" && (c.Connector != "udp-blocked" || c.Publisher != "udp-blocked") {
			t.Fatal("public PostgreSQL no longer proves WSS on both sides")
		}
	}
	if _, err := selectConnectorNATCases("ingress-unknown", ""); err == nil {
		t.Fatal("unknown ingress scenario was silently accepted")
	}
}

func TestIngressNATComponentRetainsUnprivilegedExplicitInputs(t *testing.T) {
	args := connectorNATComponentArguments("ingress", "ingress-wss-postgres")
	for _, required := range []string{"--bounding-set=-all", "--reuid=10001", "--regid=10001", "-tnl-test-tier=integration", "-tnl-connector-nat-component=ingress", "-tnl-connector-nat-scenario=ingress-wss-postgres"} {
		if !slices.Contains(args, required) {
			t.Fatal("ingress lost an explicit input or privilege fence", required)
		}
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-tnl-test-postgres-url=") {
			t.Fatal("ingress acquired control's database credentials")
		}
	}
}

func TestIngressNATRelayRecoveryFencesBothTransportsAndDirect(t *testing.T) {
	h := &connectorNATLab{prefix: "10.90"}
	for _, action := range []string{"relay-a-only", "relay-b-only"} {
		var scripts []string
		h.runCommand = func(_ context.Context, _ string, args ...string) (string, error) {
			scripts = append(scripts, strings.Join(args, " "))
			return "", nil
		}
		if err := h.action(t.Context(), action); err != nil {
			t.Fatal(err)
		}
		if len(scripts) != 2 {
			t.Fatal("relay recovery did not fence both namespaces")
		}
		blocked := "10.90.0.11"
		if action == "relay-b-only" {
			blocked = "10.90.0.10"
		}
		for side, script := range scripts {
			for _, required := range []string{[]string{"router-a", "router-b"}[side], "flush chain inet fence faults", "ip daddr != { 10.90.0.10, 10.90.0.11 }", "meta nfproto ipv6 meta l4proto udp counter drop",
				"ip daddr " + blocked + " meta l4proto { udp, tcp } th dport 8443", "ip saddr " + blocked + " meta l4proto { udp, tcp } th sport 8443"} {
				if !strings.Contains(script, required) {
					t.Fatal("relay recovery can bypass its declared fault", required, script)
				}
			}
			if strings.Contains(script, "9443") || strings.Contains(script, "9444") || strings.Contains(script, "hook output") {
				t.Fatal("relay recovery interfered with control or native sockets", script)
			}
		}
	}
}
