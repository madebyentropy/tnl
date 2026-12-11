import { parseNetworkPath } from "../../observability/network_path.ts";

function rtt(value: number | null) {
  return value === null ? "--" : value.toFixed(1);
}

function text(id: string, value: string) {
  const node = document.getElementById(id);
  if (node !== null) node.textContent = value;
}

export function showPath(state: unknown) {
  const path = parseNetworkPath(
    typeof state === "object" && state !== null && "network_path" in state
      ? state.network_path
      : undefined,
  );
  const access = path.accessPath;
  text("access-path", access ?? "unknown");
  text("ingress-region", path.ingressRegion ?? "--");
  const ingress = document.getElementById("ingress-node");
  if (ingress !== null) ingress.hidden = access === "connector";
  text("publisher-rtt", rtt(path.publisherRTTMs));
  for (const [id, direction] of [
    ["to-publisher", path.toPublisher],
    ["from-publisher", path.fromPublisher],
  ] as const) {
    text(id, direction.delivery ?? "unknown");
    const details: string[] = [];
    if (direction.delivery === "relay") {
      details.push(`relay (${direction.relayRegion ?? "--"}) · slot ${direction.slot ?? "--"}`);
      const hop = access === "public" ? "ingress" : "connector";
      const transport =
        access === "public" ? direction.ingressRelayTransport : direction.connectorRelayTransport;
      const millis =
        access === "public" ? direction.ingressRelayRTTMs : direction.connectorRelayRTTMs;
      details.push(`${hop}–relay: ${transport ?? "--"} · RTT ${rtt(millis)} ms`);
      details.push(
        `relay–publisher: ${direction.relayPublisherTransport ?? "--"} · RTT ${rtt(direction.relayPublisherRTTMs)} ms`,
      );
    }
    text(`${id}-hops`, details.join("\n"));
  }
}
