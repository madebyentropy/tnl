import type { PathObservation } from "./path.ts";

export type EdgeRTTs = {
  clientRTTMs?: number | null;
  ingressRTTMs?: number | null;
};

export function pagePathTiming(
  path: PathObservation,
  edge: string | null,
  name?: string,
  timings?: EdgeRTTs,
) {
  return `keepalive;desc="${encodeURIComponent(pathDiagram(path, edge !== null && /^[A-Z]{3}$/.test(edge) ? edge : null, name, timings))}"`;
}

export function navigationPath(timings: readonly { name: string; description: string }[]) {
  const description = timings.find((t) => t.name === "keepalive")?.description;
  if (!description || description.length > 4_096) return;
  try {
    return decodeURIComponent(description);
  } catch {
    // a missing or malformed header leaves the observation unknown.
    return;
  }
}

export function pathDiagram(
  path?: PathObservation,
  edge?: string | null,
  name?: string,
  timings: EdgeRTTs = {},
) {
  const value = (v: string | number | null | undefined) => v ?? "unknown";
  const timing = (v: number | null | undefined) =>
    v != null && Number.isFinite(v) && v > 0 && v <= 60_000 ? v.toFixed(1) : "--";
  return [
    "you",
    ` | https · RTT ${timing(timings.clientRTTMs)} ms`,
    " v",
    `edge (${edge == null ? "unknown" : `cloudflare:${edge.toLowerCase()}`})`,
    ` | https · RTT ${timing(timings.ingressRTTMs)} ms`,
    " v",
    `ingress (${value(path?.ingressRegion)})`,
    ` | ${path?.ingressRelayTransport ?? "--"} · RTT ${timing(path?.ingressRelayRTTMs)} ms`,
    " v",
    `relay (${value(path?.relayRegion)})`,
    ` | ${path?.publisherTransport ?? "--"} · RTT ${timing(path?.publisherRTTMs)} ms · slot ${path?.slot ?? "--"}`,
    " v",
    `hosting browser (${value(name)})`,
  ].join("\n");
}
