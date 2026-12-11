import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { z } from "zod";
import { collectProfile, percentile } from "./collect.ts";
import { profileArguments, referenceProfiles, referenceEnvironment } from "./profiles.ts";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true })));
});
const epoch = Date.parse("2026-12-11T12:00:00Z");
function selectedProfile(id: string) {
  const profile = referenceProfiles.find((profile) => profile.id === id);
  if (!profile) throw new Error(`unknown reference profile: ${id}`);
  return profile;
}
async function directory() {
  const path = await mkdtemp(join(tmpdir(), "tnl-reference-test-"));
  directories.push(path);
  return path;
}
async function json(path: string, name: string, value: unknown) {
  await writeFile(join(path, `${name}.json`), JSON.stringify(value));
}
async function traffic(path: string, phase: string, rate = 32, seconds = 30) {
  const rows = Array.from({ length: rate * seconds }, (_, index) => ({
    publisher_transport: phase === "direct" ? "direct" : index % 2 === 0 ? "quic" : "wss",
    url: `https://${phase === "direct" ? "direct" : `service-${index % 8}`}.fixture.test`,
    scheduled: new Date(epoch + (index * 1000) / rate).toISOString(),
    started: new Date(epoch + (index * 1000) / rate).toISOString(),
    first_body_byte: new Date(epoch + (index * 1000) / rate + 1).toISOString(),
    duration: index % 2 === 0 ? 1e6 : 2e6,
    queue_delay: 0,
  }));
  const result = {
    scheduled: rows.length,
    completed: rows.length,
    successes: rows.length,
    failures: 0,
    missed: 0,
    queue_expired: 0,
    HeldSurviving: 32,
    HeldProgressing: 32,
    requests_file: `${phase}-requests.jsonl`,
    Requests: null,
  };
  await writeFile(
    join(path, result.requests_file),
    rows.map((row) => JSON.stringify(row)).join("\n") + "\n",
  );
  await json(path, `${phase}-visitors`, [result]);
  return result;
}

test("collects exact fixed-rate direct and publisher-transport cohorts from request artifacts", async () => {
  const path = await directory();
  await traffic(path, "direct");
  await traffic(path, "tunnel");
  expect(await collectProfile(referenceProfiles[0], path)).toEqual({
    "web32.p95.direct": 2,
    "web32.p95.quic": 1,
    "web32.p95.wss": 2,
    "web32.request.p95.direct": 2,
    "web32.request.p95.quic": 1,
    "web32.request.p95.wss": 2,
    "web32.queue.p95.direct": 0,
    "web32.queue.p95.quic": 0,
    "web32.queue.p95.wss": 0,
    "web32.failures.direct": 0,
    "web32.failures.tunnel": 0,
    "load.rate": 32,
  });
});

async function retime(
  path: string,
  phase: string,
  timing: (index: number) => { wait: number; request: number },
) {
  const file = join(path, `${phase}-requests.jsonl`);
  const rows = z.array(z.object({ scheduled: z.string() }).passthrough()).parse(
    (await readFile(file, "utf8"))
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line)),
  );
  await writeFile(
    file,
    rows
      .map((row, index) => {
        const sample = timing(index);
        return JSON.stringify({
          ...row,
          started: new Date(Date.parse(row.scheduled) + sample.wait).toISOString(),
          first_body_byte: new Date(
            Date.parse(row.scheduled) + sample.wait + sample.request / 2,
          ).toISOString(),
          queue_delay: sample.wait * 1e6,
          duration: (sample.wait + sample.request) * 1e6,
        });
      })
      .join("\n") + "\n",
  );
}

test("does not mistake lower load-generator delay for faster request handling", async () => {
  const path = await directory();
  await traffic(path, "direct");
  await traffic(path, "tunnel");
  await retime(path, "direct", () => ({ wait: 9, request: 1 }));
  await retime(path, "tunnel", () => ({ wait: 0, request: 3 }));
  const metrics = await collectProfile(referenceProfiles[0], path);
  expect(metrics["web32.p95.direct"]).toBe(10);
  expect(metrics["web32.p95.quic"]).toBe(3);
  expect(metrics["web32.request.p95.direct"]).toBe(1);
  expect(metrics["web32.request.p95.quic"]).toBe(3);
  expect(metrics["web32.queue.p95.direct"]).toBe(9);
  expect(metrics["load.rate"]).toBe(32);

  // successful request handling cannot erase missed end-to-end deadlines.
  await retime(path, "direct", () => ({ wait: 300, request: 1 }));
  const delayed = await collectProfile(referenceProfiles[0], path);
  expect(delayed["web32.request.p95.direct"]).toBe(1);
  expect(delayed["web32.p95.direct"]).toBe(301);
  expect(delayed["load.rate"]).toBe(0);
});

test("computes request percentiles from each sample, not by subtracting percentiles", async () => {
  const path = await directory();
  await traffic(path, "direct");
  await traffic(path, "tunnel");
  await retime(path, "direct", (index) =>
    index % 2 ? { wait: 0, request: 5 } : { wait: 9, request: 1 },
  );
  const metrics = await collectProfile(referenceProfiles[0], path);
  expect(metrics["web32.p95.direct"]).toBe(10);
  expect(metrics["web32.queue.p95.direct"]).toBe(9);
  expect(metrics["web32.request.p95.direct"]).toBe(5);
});

test("rejects missing or impossible request delay evidence", async () => {
  const path = await directory();
  await traffic(path, "direct");
  await traffic(path, "tunnel");
  const file = join(path, "direct-requests.jsonl");
  const source = await readFile(file, "utf8");
  await writeFile(file, source.replaceAll('"queue_delay":0', '"queue_delay":3000000'));
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow("delay exceeds total");
  await writeFile(file, source.replaceAll(',"queue_delay":0', ""));
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow();
});
test("uses nearest-rank percentiles, including tails, and rejects absent samples", () => {
  expect(
    percentile(
      Array.from({ length: 100 }, (_, index) => index + 1),
      99,
    ),
  ).toBe(99);
  for (const values of [[], [NaN], [-1], [Infinity]])
    expect(() => percentile(values, 95)).toThrow();
  expect(() => percentile([1], 0)).toThrow();
});
test("never calls a lower offered rate or a missing request a successful workload", async () => {
  const path = await directory();
  const result = await traffic(path, "tunnel");
  await traffic(path, "direct");
  await json(path, "tunnel-visitors", [{ ...result, scheduled: result.scheduled + 1, missed: 1 }]);
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow("offer mismatch");
  await json(path, "tunnel-visitors", [
    {
      ...result,
      scheduled: result.scheduled,
      completed: result.completed - 1,
      successes: result.successes - 1,
      missed: 1,
    },
  ]);
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow("samples do not match");
});
test("rejects artifact traversal and mislabeled transport cohorts", async () => {
  const path = await directory();
  const result = await traffic(path, "tunnel");
  await traffic(path, "direct");
  await json(path, "tunnel-visitors", [{ ...result, requests_file: "../private.jsonl" }]);
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow(
    "invalid reference request artifact",
  );
  await json(path, "tunnel-visitors", [result]);
  const file = join(path, result.requests_file);
  await writeFile(file, (await readFile(file, "utf8")).replaceAll('"wss"', '"quic"'));
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow(
    "incomplete reference transport cohort",
  );
});
test("retains failed requests and held-stream loss across a real fault boundary", async () => {
  const path = await directory();
  const profile = selectedProfile("relay");
  const result = await traffic(path, "tunnel", 128, 100);
  const file = join(path, result.requests_file);
  const rows: Record<string, unknown>[] = (await readFile(file, "utf8"))
    .trim()
    .split("\n")
    .map((row) => JSON.parse(row));
  rows[650] = { ...rows[650], error: "visitor connection ended" };
  await writeFile(file, rows.map((row) => JSON.stringify(row)).join("\n") + "\n");
  await json(path, "tunnel-visitors", [
    { ...result, successes: result.successes - 1, failures: 1, HeldSurviving: 18 },
  ]);
  const boundary = {
    Start: new Date(epoch).toISOString(),
    End: new Date(epoch + 100_000).toISOString(),
    Fault: {
      Started: new Date(epoch + 5000).toISOString(),
      Exited: new Date(epoch + 5010).toISOString(),
      Restored: new Date(epoch + 36_000).toISOString(),
    },
    Repaired: new Date(epoch + 40_000).toISOString(),
  };
  await json(path, "tunnel-reference", boundary);
  const metrics = await collectProfile(profile, path);
  expect(metrics["relay.failures"]).toBe(1);
  expect(metrics["relay.streams"]).toBe(14);
  expect(metrics["relay.repair"]).toBe(35_000);
  expect(metrics["relay.first"]).toBeLessThan(80);
  expect(metrics["relay.gap"]).toBeGreaterThan(10);
  await json(path, "tunnel-reference", {
    ...boundary,
    Repaired: new Date(epoch + 110_000).toISOString(),
  });
  await expect(collectProfile(profile, path)).rejects.toThrow("invalid reference fault boundaries");
});
test("reference profiles always select separated, non-race, bounded workloads", () => {
  for (const profile of referenceProfiles) {
    const args = profileArguments(profile, "/private/results");
    expect(args).toContain("go:test:load:runtime");
    expect(args).toContain("HA_TOPOLOGY=1");
    expect(args).toContain("RACE=0");
    expect(args).toContain("SEED=20261211");
    expect(args).toContain("CAPACITY_ONLY=1");
    expect(args).toContain("RESULTS=/private/results");
  }
  expect(new Set(referenceProfiles.map((profile) => profile.id)).size).toBe(
    referenceProfiles.length,
  );
});

async function resources(path: string, seconds: number) {
  const before: Record<string, unknown> = {},
    after: Record<string, unknown> = {},
    trends: Record<string, unknown> = {};
  for (const name of [
    "control-a",
    "ingress-a",
    "relay-a",
    "publishers",
    "app",
    "visitor-1",
    "postgres",
  ]) {
    const base = {
      At: new Date(epoch).toISOString(),
      ProcessRunID: name,
      CPUUsec: 1000,
      Memory: 100,
      OpenFileDescriptors: 10,
      CPUQuota: "100000 100000",
      MemoryLimit: name === "control-a" ? "1073741824" : "536870912",
      OOMKills: 0,
      MemoryMaxEvents: 0,
    };
    before[name] = base;
    after[name] = {
      ...base,
      At: new Date(epoch + seconds * 1000).toISOString(),
      CPUUsec: 1000 + (1e6 * seconds) / 10,
      Memory: 200,
      OpenFileDescriptors: 11,
    };
    trends[name] = {
      samples: Math.floor(seconds / 5),
      maximum_memory: 300,
      first_minute_mean_memory: 100,
      last_minute_mean_memory: 150,
      memory_max_events: 0,
      oom_kills: 0,
    };
  }
  await json(path, "tunnel-before", { Resources: before });
  await json(path, "tunnel-after", { Resources: after });
  await json(path, "tunnel-resource-trend", trends);
}

test("reports only tnl roles, with fixed quotas, sampled peak memory, and observed CPU", async () => {
  const path = await directory();
  const profile = selectedProfile("web256");
  await traffic(path, "direct", 256);
  await traffic(path, "tunnel", 256);
  await resources(path, 30);
  const metrics = await collectProfile(profile, path);
  expect(metrics["load.rate"]).toBe(256);
  expect(metrics["load.cpu.relay"]).toBe(10);
  expect(metrics["load.memory.publisher"]).toBe(300);
  expect(Object.keys(metrics)).not.toContain("load.memory.app");
  const file = join(path, "tunnel-after.json");
  const snapshot = z
    .object({
      Resources: z.record(z.string(), z.object({ ProcessRunID: z.string() }).passthrough()),
    })
    .parse(JSON.parse(await readFile(file, "utf8")));
  const relay = snapshot.Resources["relay-a"];
  if (!relay) throw new Error("missing fixture relay");
  relay.ProcessRunID = "restarted";
  await writeFile(file, JSON.stringify(snapshot));
  await expect(collectProfile(profile, path)).rejects.toThrow("invalid process resource interval");
});
test("keeps resource growth distinct from peak usage and requires progressing streams", async () => {
  const path = await directory();
  const profile = selectedProfile("stability");
  const result = await traffic(path, "tunnel", 128, 600);
  await json(path, "tunnel-reference", {
    Start: new Date(epoch).toISOString(),
    End: new Date(epoch + 600_000).toISOString(),
  });
  await resources(path, 600);
  expect((await collectProfile(profile, path))["stability.memory.control"]).toBe(50);
  await json(path, "tunnel-visitors", [{ ...result, HeldProgressing: 0 }]);
  await expect(collectProfile(profile, path)).rejects.toThrow(
    "stability workload lost held streams",
  );
});
test("every declared resource override names an actual Compose input", async () => {
  const compose = await readFile(
    new URL("../../tests/integration/fixtures/separated-stack/compose.yaml", import.meta.url),
    "utf8",
  );
  for (const name of Object.keys(referenceEnvironment)) expect(compose).toContain(`\${${name}:-`);
});

test("the pinned runtime image checks support for seeded network impairment", async () => {
  const source = await readFile(
    new URL(
      "../../tests/integration/fixtures/separated-stack/runtime-load.Dockerfile",
      import.meta.url,
    ),
    "utf8",
  );
  expect(source).toMatch(/^FROM \S+@sha256:[a-f0-9]{64}$/m);
  expect(source).toContain("RUN tc qdisc add dev lo root netem help 2>&1 | grep -q seed");
});

test("competing traffic requires the full verified transfer on both paths", async () => {
  const path = await directory();
  const profile = selectedProfile("mixed");
  await traffic(path, "direct", 128);
  await traffic(path, "tunnel", 128);
  const bandwidth = {
    target_bytes_per_second_per_direction: 4_000_000,
    target_duration: 30e9,
    streams_per_direction: 8,
    upload_bytes_per_second: 4_000_000,
    download_bytes_per_second: 4_000_000,
    upload_bytes: 120_000_000,
    expected_upload_bytes: 120_000_000,
    download_bytes: 120_000_000,
    expected_download_bytes: 120_000_000,
    failures: 0,
  };
  await json(path, "direct-bandwidth-summary", bandwidth);
  await json(path, "tunnel-bandwidth-summary", bandwidth);
  expect((await collectProfile(profile, path))["mixed.upload"]).toBe(4_000_000 / 2 ** 20);
  await json(path, "direct-bandwidth-summary", { ...bandwidth, upload_bytes: 119_999_999 });
  await expect(collectProfile(profile, path)).rejects.toThrow();
});

test("PostgreSQL counts missed offers even when the successful latency samples look healthy", async () => {
  const path = await directory();
  await json(path, "postgres-reference", {
    target_tls_classical_compatibility: true,
    rows: 1000,
    row_bytes: 256,
  });
  for (const phase of ["direct-postgres-warm", "connect-postgres-warm"]) {
    await json(path, `${phase}-latency`, {
      samples: 7679,
      scheduled: { p95_ms: 2 },
      request: { p95_ms: 1.5 },
      queue: { p95_ms: 1 },
    });
    await json(path, `${phase}-summary`, {
      scheduled: 7680,
      successes: 7679,
      failures: 0,
      missed: 1,
      queue_expired: 0,
    });
  }
  expect(await collectProfile(selectedProfile("postgres"), path)).toEqual({
    "postgres.p95.direct": 2,
    "postgres.p95.tunnel": 2,
    "postgres.request.p95.direct": 1.5,
    "postgres.request.p95.tunnel": 1.5,
    "postgres.queue.p95.direct": 1,
    "postgres.queue.p95.tunnel": 1,
    "postgres.failures.direct": 1,
    "postgres.failures.tunnel": 1,
  });
});
