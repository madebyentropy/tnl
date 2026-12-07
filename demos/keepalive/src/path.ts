import { releaseIDSchema, runIDSchema } from "./peers/host.ts";

export const PATH_CHECK = "/__keepalive/path";
export const PATH_BYTES = 4_096;
export const validPathChallenge = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
const region = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 63 && /^[a-z0-9]+:[a-z0-9-]+$/.test(value);
const transport = (value: unknown): value is "quic" | "wss" => value === "quic" || value === "wss";
const rtt = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value > 0 && value <= 60_000;
const ingressID = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_.:-]{1,256}$/.test(value);
const ingressRunID = (value: unknown): value is string =>
  typeof value === "string" && /^ir_[A-Za-z0-9]{22}$/.test(value);
export type PathObservation = {
  schema: 1;
  challenge: string;
  releaseID: string;
  runID: string;
  ingressId: string | null;
  ingressRunId: string | null;
  ingressRegion: string | null;
  relayRegion: string | null;
  ingressRelayTransport: "quic" | "wss" | null;
  publisherTransport: "quic" | "wss" | null;
  ingressRelayRTTMs: number | null;
  publisherRTTMs: number | null;
  slot: number | null;
};

export function parsePathObservation(value: unknown): PathObservation | undefined {
  if (typeof value !== "object" || value === null) return;
  const p: Record<string, unknown> = Object.fromEntries(Object.entries(value));
  if (
    p.schema !== 1 ||
    !validPathChallenge(p.challenge) ||
    !releaseIDSchema.safeParse(p.releaseID).success ||
    !runIDSchema.safeParse(p.runID).success ||
    typeof p.releaseID !== "string" ||
    typeof p.runID !== "string" ||
    !(p.ingressId == null || ingressID(p.ingressId)) ||
    !(p.ingressRunId == null || ingressRunID(p.ingressRunId)) ||
    !(p.ingressRegion === null || region(p.ingressRegion)) ||
    !(p.relayRegion === null || region(p.relayRegion)) ||
    !(p.ingressRelayTransport === null || transport(p.ingressRelayTransport)) ||
    !(p.publisherTransport === null || transport(p.publisherTransport)) ||
    !(p.ingressRelayRTTMs === null || rtt(p.ingressRelayRTTMs)) ||
    !(p.publisherRTTMs === null || rtt(p.publisherRTTMs)) ||
    !(p.slot === null || p.slot === 0 || p.slot === 1)
  )
    return;
  return {
    schema: 1,
    challenge: p.challenge,
    releaseID: p.releaseID,
    runID: p.runID,
    ingressId: p.ingressId ?? null,
    ingressRunId: p.ingressRunId ?? null,
    ingressRegion: p.ingressRegion,
    relayRegion: p.relayRegion,
    ingressRelayTransport: p.ingressRelayTransport,
    publisherTransport: p.publisherTransport,
    ingressRelayRTTMs: p.ingressRelayRTTMs,
    publisherRTTMs: p.publisherRTTMs,
    slot: p.slot,
  };
}

export type PathResult = {
  path: PathObservation;
  host: string;
  edge: string | null;
  attempts: number;
  elapsedMs: number;
};
export function parsePathResult(value: unknown): PathResult | undefined {
  if (typeof value !== "object" || value === null) return;
  const p: Record<string, unknown> = Object.fromEntries(Object.entries(value));
  const path = parsePathObservation(p.path);
  if (
    !path ||
    typeof p.host !== "string" ||
    p.host.length > 253 ||
    !/^[a-z0-9.-]+$/.test(p.host) ||
    !(p.edge === null || (typeof p.edge === "string" && /^[A-Z]{3}$/.test(p.edge))) ||
    typeof p.attempts !== "number" ||
    !Number.isInteger(p.attempts) ||
    p.attempts < 1 ||
    p.attempts > 3 ||
    typeof p.elapsedMs !== "number" ||
    !Number.isFinite(p.elapsedMs) ||
    p.elapsedMs < 0 ||
    p.elapsedMs > 60_000
  )
    return;
  return { path, host: p.host, edge: p.edge, attempts: p.attempts, elapsedMs: p.elapsedMs };
}

// tnl replaces these fields on requests and responses. never invent a region
// from the reader, publisher hostname, or placement preference.
export function observePath(
  headers: Headers,
  releaseID: string,
  runID: string,
  challenge: string,
): PathObservation {
  const text = <T extends string>(name: string, valid: (value: unknown) => value is T) => {
    const value = headers.get(name);
    return valid(value) ? value : null;
  };
  const time = (name: string) => {
    const value = Number(headers.get(name));
    return rtt(value) ? value : null;
  };
  const hasPath =
    headers.has("Tnl-Visitor-Connection-Id") && headers.get("Tnl-Service-Run-Id") === runID;
  const slot = headers.get("Tnl-Publisher-Connection-Slot");
  return {
    schema: 1,
    challenge,
    releaseID,
    runID,
    ingressId: hasPath ? text("Tnl-Ingress-Id", ingressID) : null,
    ingressRunId: hasPath ? text("Tnl-Ingress-Run-Id", ingressRunID) : null,
    ingressRegion: hasPath ? text("Tnl-Ingress-Region", region) : null,
    relayRegion: hasPath ? text("Tnl-Relay-Region", region) : null,
    ingressRelayTransport: hasPath ? text("Tnl-Ingress-Relay-Transport", transport) : null,
    publisherTransport: hasPath ? text("Tnl-Publisher-Transport", transport) : null,
    ingressRelayRTTMs: hasPath ? time("Tnl-Ingress-Relay-Rtt-Ms") : null,
    publisherRTTMs: hasPath ? time("Tnl-Publisher-Rtt-Ms") : null,
    slot: hasPath && (slot === "0" || slot === "1") ? Number(slot) : null,
  };
}
