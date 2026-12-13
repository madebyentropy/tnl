import { expect, test } from "vitest";
import { readFileSync } from "node:fs";
import * as z from "zod/mini";
import {
  freshNetworkPath,
  observeNetworkPath,
  parseNetworkPath,
  parseNetworkPathFacts,
} from "./network_path.ts";

const conformance = z
  .object({
    now: z.string(),
    cases: z.array(
      z.object({
        name: z.string(),
        headers: z.record(z.string(), z.string()),
        want: z.nullable(z.record(z.string(), z.unknown())),
      }),
    ),
  })
  .parse(
    JSON.parse(
      readFileSync(
        new URL("../transport/httpstream/testdata/network-path-http.json", import.meta.url),
        "utf8",
      ),
    ),
  );

test.each(conformance.cases)(
  "shared HTTP and native JSON projection: $name",
  ({ headers, want }) => {
    const now = Date.parse(conformance.now);
    const path = observeNetworkPath(
      { get: (name) => headers[name] ?? null },
      "run",
      undefined,
      now,
    );
    expect(path).toEqual(parseNetworkPath(want, now));
  },
);

const now = Date.parse("2026-12-10T12:00:00Z");
const at = new Date(now - 1_000).toISOString();
const source = () => ({
  access_path: "public",
  ingress_region: "aws:us-east-1",
  publisher_rtt_ms: 60_001,
  publisher_rtt_observed_at: at,
  to_publisher: {
    delivery: "relay",
    observed_at: at,
    relay_region: "aws:us-west-1",
    publisher_connection_id: "pc-to",
    connection_slot: 0,
    connection_assignment_revision: "18446744073709551615",
    ingress_relay_transport: "quic",
    ingress_relay_rtt_ms: 60_002,
    ingress_relay_rtt_observed_at: at,
    relay_publisher_transport: "wss",
  },
  from_publisher: { delivery: "direct", observed_at: at },
});

test("native diagnostics accept positive finite RTTs independently of display caps", () => {
  const path = parseNetworkPath(source(), now);
  expect(path.publisherRTTMs).toBe(60_001);
  expect(path.toPublisher.ingressRelayRTTMs).toBe(60_002);
  expect(path.toPublisher.slot).toBe(0);
  expect(path.fromPublisher.delivery).toBe("direct");
  const limited = parseNetworkPathFacts(
    path,
    (value): value is number => typeof value === "number" && value > 0 && value <= 60_000,
    now,
  );
  expect(limited?.publisherRTTMs).toBeNull();
  expect(limited?.toPublisher.ingressRelayRTTMs).toBeNull();
  expect(limited?.fromPublisher).toEqual(path.fromPublisher);
});

test("malformed optional JSON facts preserve unrelated measurements and directions", () => {
  const value = source();
  const expected = parseNetworkPath(value, now);
  for (const [key, invalid] of [
    ["connection_slot", 2],
    ["connection_assignment_revision", "18446744073709551616"],
    ["ingress_relay_rtt_ms", Infinity],
    ["ingress_relay_transport", "tcp"],
  ]) {
    const path = parseNetworkPath(
      {
        ...value,
        to_publisher: { ...value.to_publisher, [String(key)]: invalid },
      },
      now,
    );
    expect(path.toPublisher.delivery).toBe("relay");
    expect(path.fromPublisher).toEqual(expected.fromPublisher);
    expect(path.publisherRTTMs).toBe(60_001);
  }
  const path = parseNetworkPath({ ...value, to_publisher: "bad" }, now);
  expect(path.toPublisher.delivery).toBeNull();
  expect(path.fromPublisher).toEqual(expected.fromPublisher);
});

test("each direction and RTT retains its own freshness deadline", () => {
  const value = source();
  value.publisher_rtt_observed_at = new Date(now - 60_000).toISOString();
  value.to_publisher.ingress_relay_rtt_observed_at = value.publisher_rtt_observed_at;
  const path = parseNetworkPath(value, now);
  expect(path.publisherRTTMs).toBe(60_001);
  const later = freshNetworkPath(path, now + 1);
  expect(later.publisherRTTMs).toBeNull();
  expect(later.toPublisher.ingressRelayRTTMs).toBeNull();
  expect(later.toPublisher.delivery).toBe("relay");
  expect(later.fromPublisher.delivery).toBe("direct");
  expect(freshNetworkPath(path, now + 59_001).fromPublisher.delivery).toBeNull();
  expect(parseNetworkPath(value, now - 2_000).toPublisher.delivery).toBeNull();
});

test("HTTP projection uses structural header readers and checks response ownership", () => {
  const headers = new Map(
    Object.entries({
      "Tnl-Service-Run-Id": "run",
      "Tnl-Visitor-Connection-Id": "visitor",
      "Tnl-Access-Path": "public",
      "Tnl-Publisher-Rtt-Ms": "60001",
      "Tnl-Publisher-Rtt-Observed-At": at,
      "Tnl-To-Publisher-Delivery": "relay",
      "Tnl-To-Publisher-Delivery-Observed-At": at,
      "Tnl-To-Publisher-Publisher-Connection-Id": "pc-to",
      "Tnl-To-Publisher-Publisher-Connection-Slot": "0",
      "Tnl-To-Publisher-Publisher-Connection-Assignment-Revision": "17",
      "Tnl-From-Publisher-Delivery": "direct",
      "Tnl-From-Publisher-Delivery-Observed-At": at,
    }),
  );
  const reader = { get: (name: string) => headers.get(name) ?? null };
  const path = observeNetworkPath(reader, "run", undefined, now);
  expect(path.publisherRTTMs).toBe(60_001);
  expect(path.toPublisher.slot).toBe(0);
  expect(path.fromPublisher.delivery).toBe("direct");
  expect(observeNetworkPath(reader, "other", undefined, now).accessPath).toBeNull();
  headers.set("Tnl-To-Publisher-Publisher-Connection-Slot", "2");
  expect(observeNetworkPath(reader, "run", undefined, now).toPublisher.slot).toBeNull();
});
