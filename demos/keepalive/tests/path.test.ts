import { expect, test, vi } from "vitest";
import { PATH_BYTES, observePath, parsePathObservation, parsePathResult } from "../src/path.ts";
import { pagePathTiming, navigationPath, pathDiagram } from "../src/path-display.ts";
import { pathHeaders } from "./path-headers.ts";
import { readFileSync } from "node:fs";
import * as z from "zod/mini";
import { parseNetworkPath } from "../../../internal/observability/network_path.ts";
import { parsePathFacts, observePathFacts } from "../src/path.ts";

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
        new URL(
          "../../../internal/transport/httpstream/testdata/network-path-http.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ),
  );

test.each(conformance.cases)(
  "Keepalive HTTP conformance with its display cap: $name",
  ({ headers, want }) => {
    const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(conformance.now));
    try {
      expect(observePathFacts(new Headers(headers), "run")).toEqual(
        parsePathFacts(parseNetworkPath(want)),
      );
    } finally {
      clock.mockRestore();
    }
  },
);

const run = `srun_${"a".repeat(22)}`;
const release = "b".repeat(64);
const challenge = "00000000-0000-4000-8000-000000000001";
const headers = () => new Headers(pathHeaders(run));

test("path observations report separate transports and unknown unavailable RTTs", () => {
  const path = observePath(headers(), release, run, challenge);
  expect(parsePathObservation(path)).toEqual(path);
  expect(path.toPublisher.ingressRelayRTTMs).toBeNull();
  expect(path.publisherRTTMs).toBe(12.25);
  const diagram = pathDiagram(path, "SJC", "quiet-pine");
  expect(diagram.split("\n").filter((line) => line.includes("https"))).toEqual([
    " | https · RTT -- ms",
    " | https · RTT -- ms",
  ]);
  expect(diagram).toContain("edge (cloudflare:sjc)");
  expect(diagram).toContain("ingress (aws:us-east-1)");
  expect(diagram).toContain("relay (aws:us-west-1)");
  expect(diagram).toContain("hosting browser (quiet-pine)");
  expect(pathDiagram()).toContain("hosting browser (unknown)");
  expect(pathDiagram()).toContain("edge (unknown)");
  expect(pathDiagram(path)).toContain("quic · RTT -- ms");
  expect(diagram).toContain("access: public");
  expect(diagram).toContain("end-to-end RTT: 12.3 ms");
  expect(diagram).toContain("to publisher: relay");
  expect(diagram).toContain("from publisher: direct");
  expect(diagram).toContain("relay-publisher\n   wss · RTT 4.5 ms");
  expect(diagram).toContain("slot 0");
  expect(diagram).not.toContain("RTT 16.8");
  expect(pathDiagram()).not.toContain("undefined");
});

test("untrusted, missing, stale-run and invalid values never become a path claim", () => {
  const h = headers();
  h.set("Tnl-Service-Run-Id", `srun_${"c".repeat(22)}`);
  expect(observePath(h, release, run, challenge).ingressRegion).toBeNull();
  h.set("Tnl-Service-Run-Id", run);
  h.set("Tnl-To-Publisher-Relay-Region", "<script>");
  h.set("Tnl-Publisher-Rtt-Ms", "Infinity");
  h.set("Tnl-To-Publisher-Publisher-Connection-Slot", "9");
  const path = observePath(h, release, run, challenge);
  expect(path.toPublisher.relayRegion).toBeNull();
  expect(path.publisherRTTMs).toBeNull();
  expect(path.toPublisher.slot).toBeNull();
  for (const invalid of [null, {}, { ...path, challenge: "replay" }])
    expect(parsePathObservation(invalid)).toBeUndefined();
  expect(parsePathObservation({ ...path, publisherRTTMs: NaN })).toMatchObject({
    publisherRTTMs: null,
    fromPublisher: path.fromPublisher,
  });
  expect(
    parsePathObservation({ ...path, toPublisher: { ...path.toPublisher, slot: 2 } }),
  ).toMatchObject({
    toPublisher: { ...path.toPublisher, slot: null },
    fromPublisher: path.fromPublisher,
  });
  const result = { path, host: "host.test", edge: null, attempts: 1, elapsedMs: 12 };
  expect(parsePathResult(result)).toEqual(result);
  expect(parsePathResult({ ...result, host: "<b>host</b>" })).toBeUndefined();
  expect(parsePathResult({ ...result, attempts: 4 })).toBeUndefined();
  expect(parsePathObservation({ ...path, secret: "not forwarded" })).not.toHaveProperty("secret");
});

test("navigation timing carries bounded path metadata without changing the page", () => {
  const path = observePath(headers(), release, run, challenge);
  const header = pagePathTiming(path, "SJC", "quiet-pine");
  const timings = [...header.matchAll(/(\w+);desc="([^"]*)"/g)].map(([, name, description]) => ({
    name: name ?? "",
    description: description ?? "",
  }));
  expect(navigationPath(timings)).toBe(pathDiagram(path, "SJC", "quiet-pine"));
  expect(timings[0]?.description.length).toBeLessThanOrEqual(PATH_BYTES);
  expect(navigationPath([...timings, ...timings])).toBeUndefined();
  expect(navigationPath([])).toBeUndefined();
  expect(navigationPath([{ name: "keepalive", description: "%broken" }])).toBeUndefined();
  expect(
    navigationPath([{ name: "keepalive", description: "x".repeat(PATH_BYTES + 1) }]),
  ).toBeUndefined();
  expect(pagePathTiming(path, '";dur=1')).not.toContain("dur=1");
});

test("edge RTTs describe their own hops without changing the tunnel transports", () => {
  const path = observePath(headers(), release, run, challenge);
  const now = Date.now();
  const timings = {
    clientRTTMs: 8.25,
    ingressRTTMs: 24.25,
    ingressRTTObservedAt: new Date(now).toISOString(),
    ingressRTTExpiresAt: new Date(now + 15_000).toISOString(),
  };
  const diagram = pathDiagram(path, "SJC", "quiet-pine", timings);
  expect(diagram).toContain("you\n | https · RTT 8.3 ms\n v\nedge (cloudflare:sjc)");
  expect(diagram).toContain(" | https · RTT 24.3 ms\n v\ningress (aws:us-east-1)");
  expect(diagram).toContain("quic · RTT -- ms");
  expect(diagram).toContain("relay-publisher\n   wss · RTT 4.5 ms");
  expect(diagram).toContain("end-to-end RTT: 12.3 ms");
  expect(diagram).not.toContain("from your browser");
  expect(diagram).not.toContain("tls");
  const header = pagePathTiming(path, "SJC", "quiet-pine", timings);
  expect(navigationPath([{ name: "keepalive", description: header.split('"')[1] ?? "" }])).toBe(
    diagram,
  );
});

test.each([undefined, null, 0, -1, NaN, Infinity, 60_001])(
  "unavailable edge RTT %s stays unknown",
  (rttMs) => {
    const diagram = pathDiagram(
      undefined,
      undefined,
      undefined,
      rttMs === undefined ? {} : { clientRTTMs: rttMs, ingressRTTMs: rttMs },
    );
    expect(diagram).toContain("you\n | https · RTT -- ms\n v\nedge (unknown)");
    expect(diagram).toContain(" | https · RTT -- ms\n v\ningress (unknown)");
  },
);

test.each(["public", "connector"] as const)(
  "%s access keeps asymmetric directions and their selected hops independent",
  (access) => {
    const h = new Headers(pathHeaders(run, access));
    const at = new Date(Date.now() - 1_000).toISOString();
    h.set("Tnl-To-Publisher-Delivery", "direct");
    h.set("Tnl-From-Publisher-Delivery", "relay");
    h.set("Tnl-From-Publisher-Relay-Region", "aws:eu-central-1");
    h.set("Tnl-From-Publisher-Relay-Publisher-Transport", "quic");
    h.set("Tnl-From-Publisher-Relay-Publisher-Rtt-Ms", "7");
    h.set("Tnl-From-Publisher-Relay-Publisher-Rtt-Observed-At", at);
    h.set("Tnl-From-Publisher-Ingress-Relay-Transport", "quic");
    h.set("Tnl-From-Publisher-Ingress-Relay-Rtt-Ms", "3");
    h.set("Tnl-From-Publisher-Ingress-Relay-Rtt-Observed-At", at);
    h.set("Tnl-From-Publisher-Connector-Relay-Transport", "wss");
    h.set("Tnl-From-Publisher-Connector-Relay-Rtt-Ms", "5");
    h.set("Tnl-From-Publisher-Connector-Relay-Rtt-Observed-At", at);
    h.delete("Tnl-Publisher-Rtt-Ms");
    const path = observePath(h, release, run, challenge);
    const diagram = pathDiagram(path);
    expect(diagram).toContain(`access: ${access}`);
    expect(diagram).toContain("to publisher: direct\nfrom publisher: relay");
    expect(diagram).toContain("relay (aws:eu-central-1)");
    expect(diagram).not.toContain("relay (aws:us-west-1)");
    expect(diagram).toContain("end-to-end RTT: -- ms");
    expect(diagram).toContain("relay-publisher\n   quic · RTT 7.0 ms");
    if (access === "public") {
      expect(diagram).toContain("ingress-relay\n   quic · RTT 3.0 ms");
      expect(diagram).not.toContain("connector-relay");
    } else {
      expect(diagram).toContain("connector-relay\n   wss · RTT 5.0 ms");
      expect(diagram).not.toContain("ingress");
    }
  },
);

test.each(["missing", "stale", "future"] as const)(
  "%s observations cannot select a relay or report a measured RTT",
  (kind) => {
    const h = headers();
    for (const field of [
      "Tnl-To-Publisher-Delivery-Observed-At",
      "Tnl-Publisher-Rtt-Observed-At",
    ]) {
      if (kind === "missing") h.delete(field);
      else
        h.set(field, new Date(Date.now() + (kind === "future" ? 60_000 : -60_001)).toISOString());
    }
    const path = observePath(h, release, run, challenge);
    expect(path.toPublisher.delivery).toBeNull();
    expect(path.toPublisher.relayRegion).toBeNull();
    expect(path.publisherRTTMs).toBeNull();
    expect(path.fromPublisher.delivery).toBe("direct");
  },
);

test("navigation observations expire without a new request or a synthesized peer RTT", () => {
  const h = headers();
  const older = new Date(Date.now() - 50_000).toISOString();
  h.set("Tnl-Publisher-Rtt-Observed-At", older);
  h.set("Tnl-To-Publisher-Relay-Publisher-Rtt-Observed-At", older);
  const path = observePath(h, release, run, challenge);
  const header = pagePathTiming(path, "SJC", "quiet-pine", { clientRTTMs: 8.25 });
  const entries = [{ name: "keepalive", description: header.split('"')[1] ?? "" }];
  const now = Date.now();
  const clock = vi.spyOn(Date, "now").mockReturnValue(now + 11_000);
  try {
    const diagram = navigationPath(entries);
    expect(diagram).toContain("to publisher: relay");
    expect(diagram).toContain("end-to-end RTT: -- ms");
    expect(diagram).toContain("relay-publisher\n   wss · RTT -- ms");
    expect(diagram).toContain("https · RTT 8.3 ms");
    clock.mockReturnValue(now + 60_001);
    const expired = navigationPath(entries);
    expect(expired).toContain("to publisher: unknown");
    expect(expired).toContain("from publisher: unknown");
    expect(expired).not.toContain("relay (");
    expect(expired).not.toContain("RTT 8.3");
    expect(expired).toContain("hosting browser (quiet-pine)");
  } finally {
    clock.mockRestore();
  }
});

test("retired singular headers and an unknown binding never supply a directional claim", () => {
  const h = new Headers({
    "Tnl-Access-Path": "public",
    "Tnl-Service-Run-Id": run,
    "Tnl-Visitor-Connection-Id": "visitor",
    "Tnl-Relay-Region": "aws:us-west-1",
    "Tnl-Ingress-Relay-Transport": "quic",
    "Tnl-Publisher-Transport": "wss",
    "Tnl-Publisher-Connection-Slot": "0",
  });
  expect(observePath(h, release, run, challenge).toPublisher.delivery).toBeNull();
  h.set("Tnl-To-Publisher-Delivery", "relay");
  h.set("Tnl-To-Publisher-Delivery-Observed-At", new Date(Date.now() - 1_000).toISOString());
  h.set("Tnl-To-Publisher-Publisher-Connection-Slot", "0");
  expect(observePath(h, release, run, challenge).toPublisher.slot).toBeNull();
});

test("navigation preserves a cached ingress measurement's original expiry", () => {
  vi.useFakeTimers();
  try {
    const now = Date.now();
    const path = observePath(headers(), release, run, challenge);
    const timing = {
      clientRTTMs: 8.25,
      ingressRTTMs: 24.25,
      ingressRTTObservedAt: new Date(now - 14_000).toISOString(),
      ingressRTTExpiresAt: new Date(now + 1_000).toISOString(),
    };
    const header = pagePathTiming(path, "SJC", "quiet-pine", timing);
    const entries = [{ name: "keepalive", description: header.split('"')[1] ?? "" }];
    expect(navigationPath(entries)).toContain("RTT 24.3 ms");
    vi.setSystemTime(now + 999);
    expect(navigationPath(entries)).toContain("RTT 24.3 ms");
    vi.setSystemTime(now + 1_000);
    expect(navigationPath(entries)).not.toContain("RTT 24.3 ms");
    expect(navigationPath(entries)).toContain("RTT 8.3 ms");
    expect(navigationPath(entries)).toContain("to publisher: relay");
  } finally {
    vi.useRealTimers();
  }
});

test("an invalid optional navigation field preserves the other measured directions", () => {
  const path = observePath(headers(), release, run, challenge);
  const description = encodeURIComponent(
    JSON.stringify({
      path: { ...path, publisherRTTMs: "bad", toPublisher: { ...path.toPublisher, slot: 2 } },
      renderedAt: new Date().toISOString(),
      clientRTTMs: "bad",
      ingressRTTMs: 20,
      ingressRTTObservedAt: "bad",
    }),
  );
  const diagram = navigationPath([{ name: "keepalive", description }]);
  expect(diagram).toContain("to publisher: relay");
  expect(diagram).toContain("from publisher: direct");
  expect(diagram).toContain("end-to-end RTT: -- ms");
  expect(diagram).toContain("slot --");
  expect(diagram).not.toContain("RTT 20");
});

test("two observed relays retain their own regions and RTTs through navigation", () => {
  const h = headers();
  const at = new Date(Date.now() - 1_000).toISOString();
  h.set("Tnl-From-Publisher-Delivery", "relay");
  h.set("Tnl-From-Publisher-Relay-Region", "aws:eu-central-1");
  h.set("Tnl-From-Publisher-Ingress-Relay-Transport", "wss");
  h.set("Tnl-From-Publisher-Ingress-Relay-Rtt-Ms", "8");
  h.set("Tnl-From-Publisher-Ingress-Relay-Rtt-Observed-At", at);
  h.set("Tnl-From-Publisher-Relay-Publisher-Transport", "quic");
  h.set("Tnl-From-Publisher-Relay-Publisher-Rtt-Ms", "9");
  h.set("Tnl-From-Publisher-Relay-Publisher-Rtt-Observed-At", at);
  const path = observePath(h, release, run, challenge);
  const header = pagePathTiming(path, "SJC", "quiet-pine");
  const description = header.split('"')[1] ?? "";
  expect(description.length).toBeLessThanOrEqual(PATH_BYTES);
  expect(navigationPath([{ name: "keepalive", description }])).toContain(
    "to publisher: relay\n relay (aws:us-west-1)\n slot 0\n ingress-relay\n   quic · RTT -- ms\n relay-publisher\n   wss · RTT 4.5 ms\nfrom publisher: relay\n relay (aws:eu-central-1)\n slot --\n ingress-relay\n   wss · RTT 8.0 ms\n relay-publisher\n   quic · RTT 9.0 ms",
  );
});
