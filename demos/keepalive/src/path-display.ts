import type { PathObservation } from "./path.ts";

export function pagePathTiming(path: PathObservation, edge: string | null, name?: string) {
  return `keepalive;desc="${encodeURIComponent(pathDiagram(path, edge !== null && /^[A-Z]{3}$/.test(edge) ? edge : null, name))}"`;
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

export function pathDiagram(path?: PathObservation, edge?: string | null, name?: string) {
  const value = (v: string | number | null | undefined) => v ?? "unknown";
  const timing = (v: number | null | undefined) => (v == null ? "unknown" : `${v.toFixed(1)} ms`);
  return [
    "you",
    " | https",
    " v",
    `edge (${edge == null ? "unknown" : `cloudflare:${edge.toLowerCase()}`})`,
    " | https",
    " v",
    `ingress (${value(path?.ingressRegion)})`,
    ` | ${value(path?.ingressRelayTransport)} · RTT ${timing(path?.ingressRelayRTTMs)}`,
    " v",
    `relay (${value(path?.relayRegion)})`,
    ` | ${value(path?.publisherTransport)} · RTT ${timing(path?.publisherRTTMs)} · slot ${value(path?.slot)}`,
    " v",
    `hosting browser (${value(name)})`,
  ].join("\n");
}
