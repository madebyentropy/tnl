import * as z from "zod";

const directionSchema = z.object({
  delivery: z.enum(["direct", "relay"]).optional(),
  observed_at: z.string().optional(),
  relay_region: z.string().optional(),
  publisher_connection_id: z.string().optional(),
  connection_slot: z.number().int().min(0).max(1).optional(),
  connection_assignment_revision: z
    .string()
    .regex(/^[1-9][0-9]*$/)
    .optional(),
  ingress_relay_transport: z.enum(["quic", "wss"]).optional(),
  ingress_relay_rtt_ms: z.number().positive().optional(),
  ingress_relay_rtt_observed_at: z.string().optional(),
  connector_relay_transport: z.enum(["quic", "wss"]).optional(),
  connector_relay_rtt_ms: z.number().positive().optional(),
  connector_relay_rtt_observed_at: z.string().optional(),
  relay_publisher_transport: z.enum(["quic", "wss"]).optional(),
  relay_publisher_rtt_ms: z.number().positive().optional(),
  relay_publisher_rtt_observed_at: z.string().optional(),
});
const pathSchema = z.object({
  access_path: z.enum(["public", "connector"]).optional(),
  ingress_region: z.string().optional(),
  publisher_rtt_ms: z.number().positive().optional(),
  publisher_rtt_observed_at: z.string().optional(),
  to_publisher: directionSchema.catch({}).optional(),
  from_publisher: directionSchema.catch({}).optional(),
});
const stateSchema = z.object({ network_path: pathSchema.catch({}).optional() });
const maxAgeMs = 60_000;

function fresh(at: string | undefined) {
  const age = Date.now() - Date.parse(at ?? "");
  return age >= 0 && age <= maxAgeMs;
}

function rtt(value: number | undefined, at: string | undefined) {
  return value !== undefined && Number.isFinite(value) && fresh(at) ? value.toFixed(1) : "--";
}

function text(id: string, value: string) {
  const node = document.getElementById(id);
  if (node !== null) node.textContent = value;
}

export function showPath(state: unknown) {
  const path = stateSchema.safeParse(state).data?.network_path;
  const access = path?.access_path;
  text("access-path", access ?? "unknown");
  text("ingress-region", access === "public" ? (path?.ingress_region ?? "--") : "--");
  const ingress = document.getElementById("ingress-node");
  if (ingress !== null) ingress.hidden = access === "connector";
  text("publisher-rtt", rtt(path?.publisher_rtt_ms, path?.publisher_rtt_observed_at));
  for (const [id, direction] of [
    ["to-publisher", path?.to_publisher],
    ["from-publisher", path?.from_publisher],
  ] as const) {
    const known = access !== undefined && fresh(direction?.observed_at);
    const delivery = known ? direction?.delivery : undefined;
    text(id, delivery ?? "unknown");
    const details: string[] = [];
    if (delivery === "relay" && direction !== undefined) {
      const slot =
        direction.publisher_connection_id && direction.connection_assignment_revision
          ? (direction.connection_slot ?? "--")
          : "--";
      details.push(`relay (${direction.relay_region ?? "--"}) · slot ${slot}`);
      const hop = access === "public" ? "ingress" : "connector";
      const transport =
        access === "public"
          ? direction.ingress_relay_transport
          : direction.connector_relay_transport;
      const millis =
        access === "public" ? direction.ingress_relay_rtt_ms : direction.connector_relay_rtt_ms;
      const at =
        access === "public"
          ? direction.ingress_relay_rtt_observed_at
          : direction.connector_relay_rtt_observed_at;
      details.push(`${hop}–relay: ${transport ?? "--"} · RTT ${rtt(millis, at)} ms`);
      details.push(
        `relay–publisher: ${direction.relay_publisher_transport ?? "--"} · RTT ${rtt(direction.relay_publisher_rtt_ms, direction.relay_publisher_rtt_observed_at)} ms`,
      );
    }
    text(`${id}-hops`, details.join("\n"));
  }
}
