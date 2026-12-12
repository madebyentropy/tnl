import {
  PATH_BYTES,
  INGRESS_MAX_AGE_MS,
  freshPathFacts,
  freshPathTime,
  parsePathFacts,
  pathRTT,
  pathTimestamp,
  type PathDirection,
  type PathFacts,
} from "./path.ts";

export type EdgeRTTs = {
  clientRTTMs?: number | null;
  ingressRTTMs?: number | null;
  ingressRTTObservedAt?: string | null;
  ingressRTTExpiresAt?: string | null;
};
const edgeName = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Z]{3}$/.test(value);
const hostName = (value: unknown): value is string =>
  typeof value === "string" && /^[a-z0-9-]{1,64}$/.test(value);

function freshIngressTiming(timings: EdgeRTTs, now = Date.now()) {
  const at = Date.parse(timings.ingressRTTObservedAt ?? "");
  const expires = Date.parse(timings.ingressRTTExpiresAt ?? "");
  return (
    pathRTT(timings.ingressRTTMs) &&
    at <= now + 5_000 &&
    now < expires &&
    expires === at + INGRESS_MAX_AGE_MS
  );
}

export function pagePathTiming(
  path: PathFacts,
  edge: string | null,
  name?: string,
  timings: EdgeRTTs = {},
) {
  const ingressKnown = freshIngressTiming(timings);
  const observation = {
    path: parsePathFacts(path),
    edge: edgeName(edge) ? edge : null,
    name: hostName(name) ? name : null,
    renderedAt: new Date().toISOString(),
    clientRTTMs: pathRTT(timings.clientRTTMs) ? timings.clientRTTMs : null,
    ingressRTTMs: ingressKnown ? timings.ingressRTTMs : null,
    ingressRTTObservedAt: ingressKnown ? timings.ingressRTTObservedAt : null,
    ingressRTTExpiresAt: ingressKnown ? timings.ingressRTTExpiresAt : null,
  };
  return `keepalive;desc="${encodeURIComponent(JSON.stringify(observation, (_key, value: unknown) => (value === null ? undefined : value)))}"`;
}

export function navigationObservation(timings: readonly { name: string; description: string }[]) {
  const entries = timings.filter((t) => t.name === "keepalive");
  const description = entries.length === 1 ? entries[0]?.description : undefined;
  if (!description || description.length > PATH_BYTES) return;
  try {
    const parsed: unknown = JSON.parse(decodeURIComponent(description));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return;
    const value: Record<string, unknown> = Object.fromEntries(Object.entries(parsed));
    const path = parsePathFacts(value.path);
    if (!path || !pathTimestamp(value.renderedAt)) return;
    const timings = {
      ingressRTTMs: pathRTT(value.ingressRTTMs) ? value.ingressRTTMs : null,
      ingressRTTObservedAt: pathTimestamp(value.ingressRTTObservedAt)
        ? value.ingressRTTObservedAt
        : null,
      ingressRTTExpiresAt: pathTimestamp(value.ingressRTTExpiresAt)
        ? value.ingressRTTExpiresAt
        : null,
    };
    return {
      path,
      edge: edgeName(value.edge) ? value.edge : null,
      name: hostName(value.name) ? value.name : null,
      clientRTTMs:
        freshPathTime(value.renderedAt) && pathRTT(value.clientRTTMs) ? value.clientRTTMs : null,
      ...timings,
      ingressRTTMs: freshIngressTiming(timings) ? timings.ingressRTTMs : null,
    };
  } catch {
    // a missing or malformed header leaves the observation unknown.
    return;
  }
}

export function navigationPath(timings: readonly { name: string; description: string }[]) {
  const observation = navigationObservation(timings);
  if (observation)
    return pathDiagram(
      observation.path,
      observation.edge,
      observation.name ?? undefined,
      observation,
    );
  return;
}

export function pathDiagram(
  observation?: PathFacts,
  edge?: string | null,
  name?: string,
  timings: EdgeRTTs = {},
) {
  const path = observation === undefined ? undefined : freshPathFacts(observation);
  const timing = (v: number | null | undefined) =>
    v != null && Number.isFinite(v) && v > 0 && v <= 60_000 ? v.toFixed(1) : "--";
  const direction = (label: string, value: PathDirection | undefined) => {
    const lines = [`${label}: ${value?.delivery ?? "unknown"}`];
    if (value?.delivery !== "relay") return lines;
    const hop = path?.accessPath === "public" ? "ingress" : "connector";
    const transport =
      hop === "ingress" ? value.ingressRelayTransport : value.connectorRelayTransport;
    const millis = hop === "ingress" ? value.ingressRelayRTTMs : value.connectorRelayRTTMs;
    return [
      ...lines,
      ` relay (${value.relayRegion ?? "unknown"})`,
      ` slot ${value.slot ?? "--"}`,
      ` ${hop}-relay`,
      `   ${transport ?? "--"} · RTT ${timing(millis)} ms`,
      " relay-publisher",
      `   ${value.relayPublisherTransport ?? "--"} · RTT ${timing(value.relayPublisherRTTMs)} ms`,
    ];
  };
  return [
    "you",
    ` | https · RTT ${timing(timings.clientRTTMs)} ms`,
    " v",
    `edge (${edge == null ? "unknown" : `cloudflare:${edge.toLowerCase()}`})`,
    ` | https · RTT ${timing(freshIngressTiming(timings) ? timings.ingressRTTMs : null)} ms`,
    " v",
    path?.accessPath === "connector"
      ? "connector"
      : `ingress (${path?.ingressRegion ?? "unknown"})`,
    `access: ${path?.accessPath ?? "unknown"}`,
    `end-to-end RTT: ${timing(path?.publisherRTTMs)} ms`,
    "",
    "sampled delivery",
    ...direction("to publisher", path?.toPublisher),
    ...direction("from publisher", path?.fromPublisher),
    "",
    `hosting browser (${name ?? "unknown"})`,
  ].join("\n");
}
