import { expect, test } from "vitest";
import { PATH_BYTES, observePath, parsePathObservation, parsePathResult } from "../src/path.ts";
import { pagePathTiming, navigationPath, pathDiagram } from "../src/path-display.ts";

const run = `srun_${"a".repeat(22)}`;
const release = "b".repeat(64);
const challenge = "00000000-0000-4000-8000-000000000001";
const headers = () =>
  new Headers({
    "Tnl-Service-Run-Id": run,
    "Tnl-Visitor-Connection-Id": "vc-test",
    "Tnl-Ingress-Region": "aws:us-east-1",
    "Tnl-Relay-Region": "aws:us-west-1",
    "Tnl-Ingress-Relay-Transport": "quic",
    "Tnl-Publisher-Transport": "wss",
    "Tnl-Publisher-Rtt-Ms": "12.25",
    "Tnl-Publisher-Connection-Slot": "0",
  });

test("path observations report separate transports and unknown unavailable RTTs", () => {
  const path = observePath(headers(), release, run, challenge);
  expect(parsePathObservation(path)).toEqual(path);
  expect(path.ingressRelayRTTMs).toBeNull();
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
  expect(pathDiagram(path)).toContain("wss · RTT 12.3 ms · slot 0");
  expect(pathDiagram()).not.toContain("undefined");
});

test("untrusted, missing, stale-run and invalid values never become a path claim", () => {
  const h = headers();
  h.set("Tnl-Service-Run-Id", `srun_${"c".repeat(22)}`);
  expect(observePath(h, release, run, challenge).ingressRegion).toBeNull();
  h.set("Tnl-Service-Run-Id", run);
  h.set("Tnl-Relay-Region", "<script>");
  h.set("Tnl-Publisher-Rtt-Ms", "Infinity");
  h.set("Tnl-Publisher-Connection-Slot", "9");
  const path = observePath(h, release, run, challenge);
  expect(path.relayRegion).toBeNull();
  expect(path.publisherRTTMs).toBeNull();
  expect(path.slot).toBeNull();
  for (const invalid of [
    null,
    {},
    { ...path, challenge: "replay" },
    { ...path, publisherRTTMs: NaN },
    { ...path, slot: 2 },
  ])
    expect(parsePathObservation(invalid)).toBeUndefined();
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
  expect(navigationPath([])).toBeUndefined();
  expect(navigationPath([{ name: "keepalive", description: "%broken" }])).toBeUndefined();
  expect(
    navigationPath([{ name: "keepalive", description: "x".repeat(PATH_BYTES + 1) }]),
  ).toBeUndefined();
  expect(pagePathTiming(path, '";dur=1')).not.toContain("dur=1");
});

test("edge RTTs describe their own hops without changing the tunnel transports", () => {
  const path = observePath(headers(), release, run, challenge);
  const timings = { clientRTTMs: 8.25, ingressRTTMs: 24.25 };
  const diagram = pathDiagram(path, "SJC", "quiet-pine", timings);
  expect(diagram).toContain("you\n | https · RTT 8.3 ms\n v\nedge (cloudflare:sjc)");
  expect(diagram).toContain(" | https · RTT 24.3 ms\n v\ningress (aws:us-east-1)");
  expect(diagram).toContain("quic · RTT -- ms");
  expect(diagram).toContain("wss · RTT 12.3 ms · slot 0");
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
