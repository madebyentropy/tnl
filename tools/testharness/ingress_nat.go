package main

// ingress uses the connector-side namespace in the existing lab. its public
// visitor runs beside it; only ingress-publisher delivery crosses the NATs.
// selecting ingress is explicit so the 44 connector cases keep their four shards.
func ingressNATCases() []connectorNATCase {
	return []connectorNATCase{
		{Name: "ingress-http-default-auto", Connector: "easy-strict", Publisher: "easy-strict", Ingress: true, Direct: true},
		{Name: "ingress-quality-auto", Connector: "easy-strict", Publisher: "easy-strict", Ingress: true, Direct: true, Quality: "delay"},
		{Name: "ingress-quality-prefer-direct", Connector: "easy-strict", Publisher: "easy-strict", Ingress: true, Direct: true, Quality: "delay", PathSelection: "prefer-direct"},
		{Name: "ingress-mapping", Connector: "easy-strict", Publisher: "easy-strict", Ingress: true, Direct: true, Fault: "mapping"},
		{Name: "ingress-relay-recovery", Connector: "easy-strict", Publisher: "easy-strict", Ingress: true, Direct: true, Fault: "relay-recovery"},
		{Name: "ingress-wss-http", Connector: "udp-blocked", Publisher: "udp-blocked", Ingress: true},
		{Name: "ingress-wss-postgres", Connector: "udp-blocked", Publisher: "udp-blocked", Ingress: true, Fault: "postgres"},
	}
}
