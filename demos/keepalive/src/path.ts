import { releaseIDSchema, runIDSchema } from "./peers/host.ts";

export const PATH_CHECK = "/__keepalive/path";
export const PATH_BYTES = 4_096;
export const PATH_MAX_AGE_MS = 60_000;
export const validPathChallenge = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
type Transport = "quic" | "wss";
const region = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 63 && /^(?:local|[a-z0-9]+:[a-z0-9-]+)$/.test(value);
const transport = (value: unknown): value is Transport => value === "quic" || value === "wss";
export const pathRTT = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value > 0 && value <= 60_000;
export const pathTimestamp = (value: unknown): value is string =>
  typeof value === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(value) &&
  Number.isFinite(Date.parse(value));
const identity = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_.:-]{1,256}$/.test(value);
const ingressRun = (value: unknown): value is string =>
  typeof value === "string" && /^ir_[A-Za-z0-9]{22}$/.test(value);
const accessPath = (value: unknown): value is "public" | "connector" =>
  value === "public" || value === "connector";
const delivery = (value: unknown): value is "direct" | "relay" =>
  value === "direct" || value === "relay";
const object = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value))
    : undefined;
const hops = ["ingressRelay", "connectorRelay", "relayPublisher"] as const;

type Fields<T> = {
  [K in keyof T]: T[K] extends ((value: unknown) => value is infer V) ? V | null : never;
};
const directionFields = {
  delivery,
  observedAt: pathTimestamp,
  relayRegion: region,
  slot: (value: unknown): value is 0 | 1 => value === 0 || value === 1,
  ingressRelayTransport: transport,
  ingressRelayRTTMs: pathRTT,
  ingressRelayRTTObservedAt: pathTimestamp,
  connectorRelayTransport: transport,
  connectorRelayRTTMs: pathRTT,
  connectorRelayRTTObservedAt: pathTimestamp,
  relayPublisherTransport: transport,
  relayPublisherRTTMs: pathRTT,
  relayPublisherRTTObservedAt: pathTimestamp,
};
const pathFields = {
  accessPath,
  ingressId: identity,
  ingressRunId: ingressRun,
  ingressRegion: region,
  publisherRTTMs: pathRTT,
  publisherRTTObservedAt: pathTimestamp,
};
function emptyFields<T extends object>(fields: T): Fields<T> {
  return Object.fromEntries(Object.keys(fields).map((key) => [key, null])) as Fields<T>;
}
function parseFields<T extends Record<string, (value: unknown) => boolean>>(
  value: unknown,
  fields: T,
): Fields<T> | undefined {
  const source = object(value);
  if (!source) return;
  const result: Record<string, unknown> = {};
  for (const [key, valid] of Object.entries(fields)) {
    const field = source[key] ?? null;
    if (field !== null && !valid(field)) return;
    result[key] = field;
  }
  // every field has passed its predicate or is explicitly unknown.
  return result as Fields<T>;
}
export type PathDirection = Fields<typeof directionFields>;
const unknownDirection = (): PathDirection => emptyFields(directionFields);
export type PathFacts = Fields<typeof pathFields> & {
  toPublisher: PathDirection;
  fromPublisher: PathDirection;
};
const unknownPath = (): PathFacts => ({
  ...emptyFields(pathFields),
  toPublisher: unknownDirection(),
  fromPublisher: unknownDirection(),
});
export type PathObservation = PathFacts & {
  schema: 1;
  challenge: string;
  releaseID: string;
  runID: string;
};

export function parsePathFacts(value: unknown): PathFacts | undefined {
  const p = object(value);
  if (!p) return;
  const path = parseFields(p, pathFields);
  const toPublisher = parseFields(
    p.toPublisher === undefined ? {} : p.toPublisher,
    directionFields,
  );
  const fromPublisher = parseFields(
    p.fromPublisher === undefined ? {} : p.fromPublisher,
    directionFields,
  );
  if (!path || !toPublisher || !fromPublisher) return;
  return freshPathFacts({ ...path, toPublisher, fromPublisher });
}

export function freshPathTime(at: string | null, now = Date.now()) {
  const age = now - Date.parse(at ?? "");
  return age >= 0 && age <= PATH_MAX_AGE_MS;
}

// each direction and RTT expires on its own observation, not on page delivery.
export function freshPathFacts(path: PathFacts, now = Date.now()): PathFacts {
  if (path.accessPath === null) return unknownPath();
  const direction = (value: PathDirection): PathDirection => {
    if (value.delivery === null || !freshPathTime(value.observedAt, now)) return unknownDirection();
    if (value.delivery === "direct")
      return { ...unknownDirection(), delivery: "direct", observedAt: value.observedAt };
    const result = { ...value };
    for (const hop of hops) {
      const applicable =
        hop === "relayPublisher" ||
        (hop === "ingressRelay" ? path.accessPath === "public" : path.accessPath === "connector");
      if (!applicable) result[`${hop}Transport`] = null;
      if (
        !applicable ||
        result[`${hop}RTTMs`] === null ||
        !freshPathTime(result[`${hop}RTTObservedAt`], now)
      ) {
        result[`${hop}RTTMs`] = null;
        result[`${hop}RTTObservedAt`] = null;
      }
    }
    return result;
  };
  const peerRTT = path.publisherRTTMs !== null && freshPathTime(path.publisherRTTObservedAt, now);
  return {
    ...path,
    ingressId: path.accessPath === "public" ? path.ingressId : null,
    ingressRunId: path.accessPath === "public" ? path.ingressRunId : null,
    ingressRegion: path.accessPath === "public" ? path.ingressRegion : null,
    publisherRTTMs: peerRTT ? path.publisherRTTMs : null,
    publisherRTTObservedAt: peerRTT ? path.publisherRTTObservedAt : null,
    toPublisher: direction(path.toPublisher),
    fromPublisher: direction(path.fromPublisher),
  };
}

export function parsePathObservation(value: unknown): PathObservation | undefined {
  const p = object(value),
    path = parsePathFacts(value);
  if (
    !p ||
    !path ||
    p.schema !== 1 ||
    !validPathChallenge(p.challenge) ||
    typeof p.releaseID !== "string" ||
    !releaseIDSchema.safeParse(p.releaseID).success ||
    typeof p.runID !== "string" ||
    !runIDSchema.safeParse(p.runID).success
  )
    return;
  return { schema: 1, challenge: p.challenge, releaseID: p.releaseID, runID: p.runID, ...path };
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
export function observePathFacts(headers: Headers, runID: string): PathFacts {
  if (!headers.get("Tnl-Visitor-Connection-Id") || headers.get("Tnl-Service-Run-Id") !== runID)
    return unknownPath();
  const read = <T>(name: string, valid: (value: unknown) => value is T) => {
    const value = headers.get(name);
    return valid(value) ? value : null;
  };
  const millis = (name: string) => {
    const value = Number(headers.get(name));
    return pathRTT(value) ? value : null;
  };
  const direction = (prefix: string): PathDirection => {
    const result = unknownDirection();
    result.delivery = read(prefix + "Delivery", delivery);
    result.observedAt = read(prefix + "Delivery-Observed-At", pathTimestamp);
    result.relayRegion = read(prefix + "Relay-Region", region);
    const slot = headers.get(prefix + "Publisher-Connection-Slot");
    const revision = headers.get(prefix + "Publisher-Connection-Assignment-Revision");
    const connection = read(prefix + "Publisher-Connection-Id", identity);
    if (
      connection !== null &&
      revision !== null &&
      /^[1-9][0-9]{0,19}$/.test(revision) &&
      BigInt(revision) <= 18_446_744_073_709_551_615n &&
      (slot === "0" || slot === "1")
    )
      result.slot = slot === "0" ? 0 : 1;
    for (const [hop, suffix] of [
      ["ingressRelay", "Ingress-Relay"],
      ["connectorRelay", "Connector-Relay"],
      ["relayPublisher", "Relay-Publisher"],
    ] as const) {
      result[`${hop}Transport`] = read(prefix + suffix + "-Transport", transport);
      result[`${hop}RTTMs`] = millis(prefix + suffix + "-Rtt-Ms");
      result[`${hop}RTTObservedAt`] = read(prefix + suffix + "-Rtt-Observed-At", pathTimestamp);
    }
    return result;
  };
  return freshPathFacts({
    accessPath: read("Tnl-Access-Path", accessPath),
    ingressId: read("Tnl-Ingress-Id", identity),
    ingressRunId: read("Tnl-Ingress-Run-Id", ingressRun),
    ingressRegion: read("Tnl-Ingress-Region", region),
    publisherRTTMs: millis("Tnl-Publisher-Rtt-Ms"),
    publisherRTTObservedAt: read("Tnl-Publisher-Rtt-Observed-At", pathTimestamp),
    toPublisher: direction("Tnl-To-Publisher-"),
    fromPublisher: direction("Tnl-From-Publisher-"),
  });
}

export function observePath(
  headers: Headers,
  releaseID: string,
  runID: string,
  challenge: string,
): PathObservation {
  return { schema: 1, challenge, releaseID, runID, ...observePathFacts(headers, runID) };
}
