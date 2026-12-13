import { expect, test } from "vitest";
import { observePath } from "../src/path.ts";
import { pagePathTiming } from "../src/path-display.ts";
import { pathHeaders } from "./path-headers.ts";
import {
  campaignPath,
  campaignPathTotals,
  captureCampaignPath,
  unknownCampaignPath,
  completeBrowserPath,
} from "./campaign-path.ts";

const run = `srun_${"a".repeat(22)}`;
const headers = () =>
  new Headers({
    ...pathHeaders(run),
    "Tnl-Ingress-Region": "aws:us-west-1",
    "Tnl-To-Publisher-Relay-Region": "aws:us-east-1",
  });

test("campaign acceptance requires both fresh browser publisher directions", () => {
  const h = headers();
  h.set("Tnl-From-Publisher-Delivery", "relay");
  h.set("Tnl-From-Publisher-Relay-Region", "aws:us-west-1");
  h.set("Tnl-From-Publisher-Ingress-Relay-Transport", "wss");
  h.set("Tnl-From-Publisher-Relay-Publisher-Transport", "wss");
  const path = () => observePath(h, "a".repeat(64), run, crypto.randomUUID());
  expect(completeBrowserPath(path())).toBe(true);
  for (const direction of ["To", "From"]) {
    for (const suffix of [
      "Delivery-Observed-At",
      "Relay-Region",
      "Ingress-Relay-Transport",
      "Relay-Publisher-Transport",
    ]) {
      const field = `Tnl-${direction}-Publisher-${suffix}`;
      const value = h.get(field);
      h.delete(field);
      expect(completeBrowserPath(path()), field).toBe(false);
      if (value !== null) h.set(field, value);
    }
  }
});

test("native response metadata preserves cross-region paths and both transports", () => {
  expect(campaignPath(headers())).toEqual({
    source: "native_headers",
    accessPath: "public",
    ingressRegion: "aws:us-west-1",
    toPublisher: {
      delivery: "relay",
      relayRegion: "aws:us-east-1",
      ingressRelayTransport: "quic",
      connectorRelayTransport: null,
      relayPublisherTransport: "wss",
    },
    fromPublisher: {
      delivery: "direct",
      relayRegion: null,
      ingressRelayTransport: null,
      connectorRelayTransport: null,
      relayPublisherTransport: null,
    },
  });
});

test("unavailable optional headers stay unknown without throwing or retrying", () => {
  const cause = new Error("fixture private browser endpoint");
  let reads = 0;
  const observed = captureCampaignPath(() => {
    reads++;
    throw cause;
  });
  expect(reads).toBe(1);
  expect(observed.path).toEqual(unknownCampaignPath());
  expect(observed.failure).toMatchObject({
    code: "keepalive.path_observation_failed",
    classification: "unavailable",
    retryable: false,
    message: "response path metadata could not be observed",
  });
  expect(observed.failure?.cause).toBe(cause);
  expect(JSON.stringify(observed)).not.toContain(cause.message);
  expect(captureCampaignPath(headers)).toEqual({ path: campaignPath(headers()) });
});

test("the actual public edge timing format retains the upstream path", () => {
  const path = observePath(headers(), "c".repeat(64), run, crypto.randomUUID());
  const response = new Headers({
    "X-Keepalive-Run": run,
    "Server-Timing": pagePathTiming(path, "SJC", "fixture"),
  });
  expect(campaignPath(response)).toEqual({
    ...campaignPath(headers()),
    source: "edge_server_timing",
  });
});

test("Cloudflare's additional Server-Timing metrics do not hide the keepalive path", () => {
  const path = observePath(headers(), "c".repeat(64), run, crypto.randomUUID());
  const timing = pagePathTiming(path, "LAX", "fixture");
  for (const value of [
    `${timing}, cfEdge;dur=5,cfOrigin;dur=0,cfWorker;dur=219`,
    `cfEdge;dur=5, ${timing}, cfWorker;dur=219`,
  ]) {
    const response = new Headers({ "X-Keepalive-Run": run, "Server-Timing": value });
    expect(campaignPath(response)).toEqual({
      ...campaignPath(headers()),
      source: "edge_server_timing",
    });
  }
  expect(
    campaignPath(new Headers({ "X-Keepalive-Run": run, "Server-Timing": `${timing}, ${timing}` })),
  ).toEqual(unknownCampaignPath());
});

test("missing, malformed, oversized, and incomplete metadata never implies west routing", () => {
  for (const response of [
    new Headers(),
    new Headers({ "Tnl-Ingress-Region": "aws:us-west-1" }),
    new Headers({ "X-Keepalive-Run": run, "Server-Timing": 'keepalive;desc="%invalid"' }),
    new Headers({ "X-Keepalive-Run": run, "Server-Timing": "a".repeat(8193) }),
  ])
    expect(campaignPath(response)).toEqual(unknownCampaignPath());
  const unrecognized = headers();
  unrecognized.set("Tnl-To-Publisher-Relay-Region", "secret arbitrary value");
  unrecognized.set("Tnl-To-Publisher-Relay-Publisher-Transport", "unknown transport");
  expect(campaignPath(unrecognized)).toMatchObject({
    toPublisher: { relayRegion: null, relayPublisherTransport: null },
  });
  expect(JSON.stringify(campaignPath(unrecognized))).not.toContain("secret");
});

test("route totals distinguish west-only, observed non-west hops, and unknown paths", () => {
  const totals = campaignPathTotals();
  const west = headers();
  west.set("Tnl-To-Publisher-Relay-Region", "aws:us-west-1");
  totals.record("reader", campaignPath(west));
  totals.record("reader", campaignPath(west));
  totals.record("presence", campaignPath(headers()));
  totals.record("verification", unknownCampaignPath());
  const partial = headers();
  partial.delete("Tnl-Ingress-Region");
  totals.record("publisher", campaignPath(partial));
  expect(totals.snapshot()).toMatchObject({
    samples: 5,
    westOnly: 2,
    nonWestObserved: 2,
    unknown: 1,
  });
  expect(totals.snapshot().groups).toHaveLength(4);
  expect(totals.snapshot().groups[0]?.samples).toBe(2);
});

test("a missing return direction cannot prove a west-only path", () => {
  const h = headers();
  h.set("Tnl-To-Publisher-Relay-Region", "aws:us-west-1");
  h.delete("Tnl-From-Publisher-Delivery-Observed-At");
  const totals = campaignPathTotals();
  totals.record("reader", campaignPath(h));
  expect(totals.snapshot()).toMatchObject({ westOnly: 0, unknown: 1 });
  h.set("Tnl-From-Publisher-Delivery", "relay");
  h.set("Tnl-From-Publisher-Delivery-Observed-At", new Date(Date.now() - 1_000).toISOString());
  h.set("Tnl-From-Publisher-Relay-Region", "aws:eu-central-1");
  totals.record("reader", campaignPath(h));
  expect(totals.snapshot()).toMatchObject({ westOnly: 0, nonWestObserved: 1, unknown: 1 });
});
