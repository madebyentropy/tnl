import { expect, test } from "vitest";
import { campaignPlan, campaignInfrastructure, readerSSH } from "./campaign.ts";
import { runArrivals } from "./arrivals.ts";
import { build } from "esbuild";

const release = {
  id: "a".repeat(64),
  assets: [
    { path: "/index.html", size: 100, sha256: "b".repeat(64) },
    { path: "/app.js", size: 1_000, sha256: "c".repeat(64) },
  ],
};
const settings = () => ({
  schema: 1,
  site: "https://keepthisalive.com",
  release: release.id,
  serverDigest: `sha256:${"d".repeat(64)}`,
  maxArrivals: 100,
  maxDecodedBytes: 200_000,
  concurrencyPerReader: 2,
  connections: "fresh",
  stages: [
    { rate: 7, seconds: 3 },
    { rate: 0, seconds: 1 },
  ],
  readers: [
    { id: "i-00000000000000001", region: "us-east-1", weight: 4 },
    { id: "i-00000000000000002", region: "us-west-1", weight: 1 },
  ],
});

test("missing monitoring, a new serving image, and stale metrics stop the campaign", () => {
  const now = Date.now();
  const sample = {
    schema: 1,
    event: "infrastructure",
    at: now,
    complete: true,
    regions: ["us-east-1", "us-west-1"].map((region) => {
      const roles = [
        "ingress",
        "relay-a",
        "relay-b",
        ...(region === "us-east-1" ? ["control"] : []),
      ];
      return {
        region,
        services: roles.map((role) => ({
          role,
          tasks: [{ status: "RUNNING", digest: settings().serverDigest }],
        })),
        metrics: roles.flatMap((role) =>
          ["CPUUtilization", "MemoryUtilization"].map((name) => ({
            name: `${role}.${name}`,
            at: new Date(now).toISOString(),
            value: 12,
          })),
        ),
      };
    }),
  };
  expect(campaignInfrastructure(sample, settings().serverDigest, now)).toBeDefined();
  expect(() =>
    campaignInfrastructure({ ...sample, complete: false }, settings().serverDigest, now),
  ).toThrow();
  expect(() => campaignInfrastructure(sample, `sha256:${"e".repeat(64)}`, now)).toThrow();
  expect(() => campaignInfrastructure(sample, settings().serverDigest, now + 61_000)).toThrow();
  sample.regions[0]?.metrics.splice(0, 1);
  expect(() => campaignInfrastructure(sample, settings().serverDigest, now)).toThrow();
});

test("campaign bounds are aggregate, pin the release, and leave defaults untouched", () => {
  const plan = campaignPlan(settings(), release);
  expect(plan.arrivals).toBe(21);
  expect(plan.seconds).toBe(4);
  expect(plan.shards.map((s) => s.residues.length)).toEqual([4, 1]);
  for (const change of [
    { maxArrivals: 20 },
    { maxDecodedBytes: 20_000 },
    { release: "d".repeat(64) },
    { site: "https://start.keepthisalive.com" },
    { stages: [{ rate: 101, seconds: 1 }] },
    { stages: Array.from({ length: 3 }, () => ({ rate: 0.01, seconds: 3_600 })) },
    { readers: [settings().readers[0], settings().readers[0]] },
  ])
    expect(() => campaignPlan({ ...settings(), ...change }, release)).toThrow();
});

test("regional schedules partition every global slot once, including fractional final shares", async () => {
  const plan = campaignPlan(settings(), release);
  const all: number[] = [];
  const results = await Promise.all(
    plan.shards.map(async (shard) => {
      let now = 5_000;
      return runArrivals({
        rate: 7,
        durationMs: 3_000,
        concurrency: 10,
        signal: new AbortController().signal,
        startAt: 5_000,
        shard,
        clock: () => now,
        sleep: async (ms) => {
          now += ms;
        },
        issue: async () => ({ ok: true, reason: "verified" }),
        record: (event) => all.push(event.slot),
      });
    }),
  );
  expect(all.sort((a, b) => a - b)).toEqual(Array.from({ length: 21 }, (_, n) => n));
  expect(new Set(all).size).toBe(21);
  expect(results.reduce((sum, r) => sum + r.scheduled, 0)).toBe(21);
});

test("a late regional start retains missed slots without replaying a burst", async () => {
  let issues = 0;
  const result = await runArrivals({
    rate: 10,
    durationMs: 1_000,
    concurrency: 10,
    signal: new AbortController().signal,
    startAt: 1_000,
    shard: { residues: [1], modulus: 2 },
    clock: () => 5_000,
    issue: async () => {
      issues++;
      return { ok: true, reason: "verified" };
    },
    record: () => {},
  });
  expect(issues).toBe(0);
  expect(result.scheduled).toBe(5);
  expect(result.skipped.late).toBe(5);
});

test("SSH uses pinned worker identity and never adopts new host keys", () => {
  const args = readerSSH({
    id: "i-00000000000000001",
    role: "reader",
    region: "us-east-1",
    ssh: { host: "192.0.2.1", key: "/private/key", knownHosts: "/private/hosts" },
  });
  expect(args).toContain("StrictHostKeyChecking=yes");
  expect(args).toContain("HostKeyAlias=i-00000000000000001");
  expect(args.at(-1)).toBe("ubuntu@192.0.2.1");
});

test("the remote reader is a bounded self-contained Node program", async () => {
  const result = await build({
    entryPoints: [new URL("./campaign-reader.ts", import.meta.url).pathname],
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node24",
    minify: true,
    write: false,
  });
  const code = result.outputFiles[0]?.text ?? "";
  expect(code.length).toBeGreaterThan(1_000);
  expect(Buffer.byteLength(code)).toBeLessThan(120_000);
  expect(code).not.toContain("KEEPALIVE_METRICS_TOKEN");
});
