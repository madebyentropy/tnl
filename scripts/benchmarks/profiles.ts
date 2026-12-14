// these fixed workloads define reference suite 3. changing their meaning requires
// a new suite version, not silently accepting a different regression baseline.
export const referenceProfiles = [
  { id: "web32", profile: "traffic", rate: 32, services: 8 },
  { id: "web128", profile: "traffic", rate: 128, services: 8 },
  { id: "web256", profile: "traffic", rate: 256, services: 8 },
  { id: "mixed", profile: "mixed", rate: 128, services: 8 },
  { id: "latency", profile: "traffic", rate: 128, services: 8, scenario: "latency" },
  { id: "loss", profile: "traffic", rate: 128, services: 8, scenario: "packet-loss" },
  { id: "relay", profile: "fault", rate: 128, services: 8, scenario: "relay-kill" },
  { id: "control", profile: "fault", rate: 128, services: 8, scenario: "control-restart" },
  { id: "stability", profile: "stability", rate: 128, services: 8 },
  { id: "fleet8", profile: "fleet", rate: 128, services: 8 },
  { id: "fleet32", profile: "fleet", rate: 128, services: 32 },
  { id: "postgres", profile: "postgres", rate: 256, services: 1 },
  // give the relays a longer RTT than the local UDP path, keeping both
  // available for probes and for the retained-socket fallback measurement.
  { id: "udp-auto", profile: "connector-udp", rate: 64, services: 1, scenario: "latency" },
  { id: "udp-prefer-direct", profile: "connector-udp", rate: 64, services: 1, scenario: "latency" },
  // compare relay-only and adaptive delivery on the same unshaped bridge.
  { id: "udp-relay-only", profile: "connector-udp", rate: 64, services: 1 },
  { id: "udp-adaptive", profile: "connector-udp", rate: 64, services: 1 },
] as const;

export type ReferenceProfile = (typeof referenceProfiles)[number];

export const referenceEnvironment = {
  CONTROL_CPUS: "1",
  CONTROL_MEMORY: "1g",
  INGRESS_CPUS: "1",
  INGRESS_MEMORY: "512m",
  RELAY_A_CPUS: "1",
  RELAY_A_MEMORY: "512m",
  RELAY_B_CPUS: "1",
  RELAY_B_MEMORY: "512m",
  PUBLISHER_CPUS: "1",
  PUBLISHER_MEMORY: "512m",
  CONNECTOR_CPUS: "1",
  CONNECTOR_MEMORY: "512m",
  APP_CPUS: "1",
  APP_MEMORY: "512m",
  DATABASE_CPUS: "1",
  DATABASE_MEMORY: "512m",
  VISITOR_CPUS: "1",
  VISITOR_MEMORY: "512m",
} as const;

export function profileArguments(profile: ReferenceProfile, results: string): string[] {
  const udp = profile.profile === "connector-udp";
  const workers = udp ? 16 : profile.profile === "postgres" ? 8 : 64;
  return [
    "go:test:load:runtime",
    `REFERENCE=${udp ? profile.id : profile.profile}`,
    `RESULTS=${results}`,
    `WORKLOAD=${udp || profile.profile === "postgres" ? profile.profile : "public-url"}`,
    `PUBLIC_URLS=${profile.services}`,
    `RPS=${profile.rate}`,
    `SCENARIO=${"scenario" in profile ? profile.scenario : "relay-restart"}`,
    "DURATION=30s",
    "START_PARALLEL=4",
    "READY_TIMEOUT=90s",
    "SERVICE_CERTIFICATE_WORKERS=8",
    "CAPACITY_ONLY=1",
    "HA_TOPOLOGY=1",
    "HELD_STREAMS=0",
    `WORKERS=${workers}`,
    `QUEUE=${workers}`,
    "NETWORK_PATH=publisher",
    "RTT=20ms",
    "LOSS=0.1",
    "SEED=20261211",
    "RACE=0",
    "VISITOR_MEMORY=512m",
  ];
}
