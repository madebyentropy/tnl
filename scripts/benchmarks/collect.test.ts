import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { z } from "zod";
import { collectProfile, percentile } from "./collect.ts";
import {
  addProfileMetrics,
  benchmarkPlan,
  profileArguments,
  referenceProfiles,
  referenceEnvironment,
} from "./profiles.ts";
import { correctnessFailures } from "./results.ts";
import { benchmarkMetrics } from "./schema.ts";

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
async function traffic(path: string, phase: string, rate = 32, seconds = 30, services = 8) {
  const direct = phase.startsWith("direct");
  const rows = Array.from({ length: rate * seconds }, (_, index) => ({
    publisher_transport: direct ? "direct" : index % 2 === 0 ? "quic" : "wss",
    url: `https://service-${index % (direct ? services / 2 : services)}.fixture.test`,
    scheduled: new Date(epoch + (index * 1000) / rate).toISOString(),
    started: new Date(epoch + (index * 1000) / rate).toISOString(),
    first_body_byte: new Date(epoch + (index * 1000) / rate + 1).toISOString(),
    duration: index % 2 === 0 ? 1e6 : 2e6,
    queue_delay: 0,
    bytes: 32768,
    tls: seconds === 100 || phase.endsWith("-new") ? 500_000 : 0,
  }));
  const result = {
    rate,
    offer_duration: seconds * 1e9,
    bytes: rows.length * 32768,
    timeouts: 0,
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
  const rows = source.trim().split("\n");
  rows.copyWithin(4, 0, 1);
  await writeFile(file, rows.join("\n") + "\n");
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow(
    "duplicate reference offer",
  );
  await writeFile(file, source.replace('"duration":1000000', '"duration":5000000001'));
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow(
    "invalid successful reference request",
  );
  await writeFile(file, source.replace('"bytes":32768', '"bytes":32767'));
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow(
    "invalid verified byte count",
  );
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
  const original = await readFile(file, "utf8");
  await writeFile(file, original.replace('"wss"', '"quic"'));
  await expect(collectProfile(referenceProfiles[0], path)).rejects.toThrow(
    "invalid reference transport cohort",
  );
  await writeFile(file, original.replaceAll('"wss"', '"quic"'));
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
    {
      ...result,
      successes: result.successes - 1,
      failures: 1,
      bytes: result.bytes - 32768,
      HeldSurviving: 18,
    },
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

test("one-pass plans select existing workloads and cannot claim a full load ladder", () => {
  const quick = benchmarkPlan("quick");
  expect(quick.profiles.map((p) => p.id)).toEqual(["web32", "udp-auto", "ingress-udp-udp"]);
  expect(quick.samples).toBe(1);
  const nightly = benchmarkPlan("nightly");
  expect(nightly.samples).toBe(3);
  expect(nightly.profiles.map(({ id }) => id)).toEqual([
    "web32",
    "web256",
    "postgres",
    "udp-auto",
    "udp-relay-only",
    "ingress-udp-udp",
  ]);
  expect(benchmarkPlan("full").profiles).toHaveLength(25);
  expect(benchmarkPlan("profile", "udp-relay-only").profiles).toEqual([
    selectedProfile("udp-relay-only"),
  ]);
  expect(() => benchmarkPlan("profile")).toThrow();
  expect(() => benchmarkPlan("profile", "udp-missing")).toThrow("unknown profile");
  expect(() => benchmarkPlan("full", "web32")).toThrow();
  const values = { "web32.failures.direct": 1, "load.rate": 0 };
  const single = {};
  addProfileMetrics(single, values, quick.mode);
  expect(single).toEqual({ "web32.failures.direct": 1 });
  expect(correctnessFailures(single)).toEqual([expect.stringContaining("web32.failures.direct")]);
  expect(() => addProfileMetrics(single, values, quick.mode)).toThrow("duplicate");
  const full = {};
  for (const rate of [0, 128, 32]) addProfileMetrics(full, { "load.rate": rate }, "full");
  expect(full).toEqual({ "load.rate": 128 });
});

type Carrier = "direct" | "udp" | "wss" | "mixed";
async function resources(
  path: string,
  seconds: number,
  phase = "tunnel",
  first: Carrier = "direct",
  last: Carrier = first,
) {
  const before: Record<string, unknown> = {},
    after: Record<string, unknown> = {},
    trends: Record<string, unknown> = {};
  for (const name of [
    "control-a",
    "ingress-a",
    "ingress-b",
    "relay-a",
    "relay-b",
    "publishers",
    "connector",
    "app",
    "visitor-1",
    "postgres",
  ]) {
    const carrier = name === "publishers" ? last : first;
    const idle = {
      Attempted: 0,
      Submitted: 0,
      Received: 0,
      SendDropped: 0,
      ReceiveDropped: 0,
      ProbeSent: 0,
      ProbeReceived: 0,
    };
    const active = {
      ...idle,
      Attempted: 150_000_000,
      Submitted: 150_000_000,
      Received: 150_000_000,
    };
    const mixed = carrier === "mixed";
    const outgoing = name === "publishers" ? "slot1" : "slot0";
    const slot = (key: string) => ({
      ...idle,
      ...(carrier === "direct"
        ? {}
        : key === outgoing
          ? { Attempted: active.Attempted, Submitted: active.Submitted }
          : { Received: active.Received }),
      ProbeSent: 10,
      ProbeReceived: 10,
    });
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
      Allocations: 0,
      AllocatedBytes: 0,
      ThrottledUsec: 0,
      Direct: carrier === "direct",
      DirectAvailable: carrier === "direct" || mixed,
      Packets: { direct: idle, udp: idle, wss: idle, slot0: idle, slot1: idle },
    };
    before[name] = base;
    after[name] = {
      ...base,
      At: new Date(epoch + seconds * 1000).toISOString(),
      CPUUsec: 1000 + (1e6 * seconds) / 10,
      Allocations: 100,
      AllocatedBytes: 10000,
      ThrottledUsec: 1000,
      Packets:
        name === "ingress-b"
          ? base.Packets
          : {
              slot0: slot("slot0"),
              slot1: slot("slot1"),
              direct:
                carrier === "direct" || mixed
                  ? {
                      ...active,
                      ...(mixed &&
                        name === "connector" && { Attempted: 450_000_000, Submitted: 450_000_000 }),
                      ...(mixed && name === "publishers" && { Received: 450_000_000 }),
                      ProbeSent: 10,
                      ProbeReceived: 10,
                    }
                  : idle,
              udp: {
                ...(carrier === "udp" || mixed ? active : idle),
                ProbeSent: 10,
                ProbeReceived: 10,
              },
              wss: { ...(carrier === "wss" ? active : idle), ProbeSent: 10, ProbeReceived: 10 },
            },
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
  await json(path, `${phase}-before`, { Resources: before });
  await json(path, `${phase}-after`, { Resources: after });
  await json(path, `${phase}-resource-trend`, trends);
}

async function impairment(path: string, publishers: string[]) {
  const components = [...publishers, "relay-a", "relay-b"];
  await json(path, "network-impairment", {
    scenario: "latency",
    path: "publisher",
    options: ["delay", "10ms", "seed", "20261211"],
    endpoints: components.map((service) => ({ service })),
  });
  for (const name of components)
    await json(path, `${name}-netem`, { qdisc: [{ kind: "netem", packets: 100 }] });
}

test("requires active impairment on each declared link even when all responses succeeded", async () => {
  const path = await directory();
  const profile = selectedProfile("latency");
  await traffic(path, "direct", 128);
  await traffic(path, "tunnel", 128);
  await impairment(path, ["publishers", "publishers-2", "publishers-3", "publishers-4"]);
  expect((await collectProfile(profile, path))["latency.failures.tunnel"]).toBe(0);
  await expect(collectProfile(selectedProfile("loss"), path)).rejects.toThrow();
  await json(path, "relay-b-netem", { qdisc: [{ kind: "netem", packets: 0 }] });
  await expect(collectProfile(profile, path)).rejects.toThrow(
    "inactive publisher–relay impairment",
  );
});

async function connectorWorkload(path: string, first: Carrier = "direct", last: Carrier = first) {
  await json(path, "connect-cleanup", { open_runs: 0, live_native_owners: 0 });
  for (const carrier of ["tcp", "udp"]) {
    for (const workers of [1, 16]) {
      for (const size of [256, 65536]) {
        if (carrier === "udp")
          await resources(path, 30, `echo-${size}-${workers}-udp`, first, last);
        const missed = carrier === "udp" && workers === 1 && size === 256 ? 1 : 0;
        const completed = 1920 - missed;
        const rows = Array.from({ length: completed }, (_, i) => ({
          publisher_transport: carrier === "tcp" ? "direct" : last === "wss" ? "wss" : "quic",
          url: "tcp://127.0.0.1:9999",
          scheduled: new Date(epoch + (i * 1000) / 64).toISOString(),
          started: new Date(epoch + (i * 1000) / 64 + 1).toISOString(),
          first_body_byte: new Date(epoch + (i * 1000) / 64 + 2).toISOString(),
          tls: 0,
          queue_delay: 1e6,
          duration: 3e6,
          bytes: size + 4,
        }));
        await json(path, `echo-${size}-${workers}-${carrier}-visitors`, [
          {
            workers,
            timeouts: 0,
            rate: 64,
            offer_duration: 30e9,
            queue_slots: 16,
            scheduled: 1920,
            missed,
            completed,
            successes: completed,
            failures: 0,
            queue_expired: 0,
            bytes: completed * (size + 4),
            Requests: rows,
          },
        ]);
      }
      for (const direction of ["u", "d", "b"]) {
        if (carrier === "udp")
          await resources(path, 2, `stream-${direction}-${workers}-udp`, first, last);
        await json(path, `stream-${direction}-${workers}-${carrier}`, {
          direction,
          workers,
          elapsed: 2e9,
          bytes: (direction === "b" ? 16 : 8) * workers * 2 ** 20,
        });
      }
    }
  }
}

test("connector measurements require direct delivery, retained sockets and complete byte counts", async () => {
  const path = await directory();
  const profile = selectedProfile("udp-auto");
  await connectorWorkload(path);
  await impairment(path, ["publishers"]);
  const evidence = {
    policy: "auto",
    direct: true,
    relay_sends: 0,
    relay_receives: 0,
    relay_probes: 200,
    sessions: 2,
  };
  await json(path, "udp-path", evidence);
  const continuity = {
    dropped_in: 12,
    dropped_out: 10,
    fallback_sends: 33,
    fallback_receives: 44,
    recovery_sends: 0,
    recovery_receives: 0,
    selections: 1,
    sessions: 2,
  };
  await json(path, "udp-continuity", continuity);
  await json(path, "udp-recovery", { retained: 16, fallback: 2e9, recovery: 3e9 });
  const metrics = await collectProfile(profile, path);
  expect(Object.keys(metrics).sort()).toEqual(
    benchmarkMetrics
      .map(({ id }) => id)
      .filter((id) => id.startsWith("udp-auto."))
      .sort(),
  );
  expect(metrics).toMatchObject({
    "udp-auto.echo.256.1.failures.udp": 1,
    "udp-auto.echo.256.1.request.p95.udp": 2,
    "udp-auto.echo.256.1.p95.udp": 3,
    "udp-auto.stream.b.16.udp": 128,
    "udp-auto.stream.d.16.tcp": 64,
    "udp-auto.cpu.connector": 10,
    "udp-auto.recovery": 3000,
  });
  expect(correctnessFailures(metrics)).toContainEqual(
    expect.stringContaining("udp-auto.echo.256.1.failures.udp"),
  );
  await expect(collectProfile(selectedProfile("udp-prefer-direct"), path)).rejects.toThrow();
  await json(path, "udp-path", { ...evidence, relay_receives: 1 });
  await expect(collectProfile(profile, path)).rejects.toThrow();
  await json(path, "udp-path", evidence);
  for (const invalid of [
    { sessions: 3 },
    { selections: 2 },
    { dropped_out: 0 },
    { fallback_receives: 0 },
    { recovery_sends: 1 },
  ]) {
    await json(path, "udp-continuity", { ...continuity, ...invalid });
    await expect(collectProfile(profile, path)).rejects.toThrow();
  }
  await json(path, "udp-continuity", continuity);
  await json(path, "stream-b-16-udp", {
    workers: 16,
    direction: "b",
    elapsed: 2e9,
    bytes: 256 * 2 ** 20 - 1,
  });
  await expect(collectProfile(profile, path)).rejects.toThrow();
  await json(path, "udp-recovery", { retained: 15, fallback: 2e9, recovery: 3e9 });
  await expect(collectProfile(profile, path)).rejects.toThrow("retained");
});

test("relay-only requires bidirectional data in each window; adaptive keeps mixed paths and misses", async () => {
  const path = await directory();
  await connectorWorkload(path, "udp");
  const relay = selectedProfile("udp-relay-only");
  const adaptive = selectedProfile("udp-adaptive");
  const evidence = {
    profile: relay.id,
    policy: "auto",
    selections: 1,
    sessions: 2,
    invalid: 0,
    relay_probes: 100,
  };
  await json(path, "udp-path", evidence);
  const payload = {
    relay_sent: 150_000_000,
    relay_received: 150_000_000,
    direct_sent: 0,
    direct_received: 0,
  };
  for (const role of ["connector", "publisher"]) {
    await json(path, `udp-${role}`, { states: [], direct_attempts_succeeded: 0 });
  }
  const phases = ["echo-256", "echo-65536", "stream-u", "stream-d", "stream-b"].flatMap((prefix) =>
    [1, 16].map((workers) => `${prefix}-${workers}-udp-delivery`),
  );
  for (const phase of phases) await json(path, phase, payload);
  const metrics = await collectProfile(relay, path);
  expect(metrics["udp-relay-only.stream.b.16.relay"]).toBe(128);
  expect(metrics["udp-relay-only.echo.256.1.failures.relay"]).toBe(1);
  await json(path, "stream-b-16-udp-delivery", { ...payload, relay_received: 1 });
  await expect(collectProfile(relay, path)).rejects.toThrow("incomplete connector path evidence");
  await json(path, "stream-b-16-udp-delivery", { ...payload, direct_sent: 1 });
  await expect(collectProfile(relay, path)).rejects.toThrow("direct data");
  await json(path, "udp-path", { ...evidence, profile: adaptive.id });
  await expect(collectProfile(adaptive, path)).rejects.toThrow("missing path selection");
  await json(path, "udp-connector", {
    states: ["checking", "direct", "relay", "checking", "relay", "direct"],
    direct_attempts_succeeded: 2,
  });
  await json(path, "udp-publisher", {
    states: ["checking", "direct"],
    direct_attempts_succeeded: 1,
  });
  for (const phase of phases) {
    const name = phase.replace("-delivery", "");
    await resources(path, name.startsWith("echo-") ? 30 : 2, name, "mixed");
    await json(path, phase, { ...payload, direct_sent: 450_000_000, direct_received: 150_000_000 });
  }
  const mixed = await collectProfile(adaptive, path);
  await resources(path, 2, "stream-b-16-udp");
  await json(path, "stream-b-16-udp-delivery", payload);
  await expect(collectProfile(adaptive, path)).rejects.toThrow(
    "incomplete connector path evidence",
  );
  expect(mixed).toMatchObject({
    "udp-adaptive.switches.connector": 2,
    "udp-adaptive.switches.publisher": 0,
    "udp-adaptive.relay_share.sent": 25,
    "udp-adaptive.relay_share.received": 50,
    "udp-adaptive.echo.256.1.failures.auto": 1,
  });
  for (const [profile, data] of [
    [relay, metrics],
    [adaptive, mixed],
  ] as const) {
    expect(Object.keys(data).sort()).toEqual(
      benchmarkMetrics
        .map(({ id }) => id)
        .filter((id) => id.startsWith(`${profile.id}.`))
        .sort(),
    );
  }
});

test("ingress requires the named carrier and authenticated return data on both legs", async () => {
  const path = await directory();
  const profile = selectedProfile("ingress-udp-wss");
  await connectorWorkload(path, "udp", "wss");
  const measured = await collectProfile(profile, path);
  expect(measured["ingress-udp-wss.stream.b.16.relay"]).toBe(128);
  expect(measured["ingress-udp-wss.allocations_gib"]).toBe(2000);
  await resources(path, 2, "stream-b-16-udp", "udp", "udp");
  await expect(collectProfile(profile, path)).rejects.toThrow("unexpected udp data");
  await resources(path, 2, "stream-b-16-udp", "udp", "wss");
  const name = "stream-b-16-udp-after";
  const after = JSON.parse(await readFile(join(path, `${name}.json`), "utf8"));
  const packets = after.Resources.publishers.Packets;
  packets.slot0.Received = 0;
  await json(path, name, after);
  await expect(collectProfile(profile, path)).rejects.toThrow("inconsistent relay Received");
  // aggregate traffic matches, but the upload arrived on the wrong slot.
  packets.slot1.Received = packets.wss.Received;
  await json(path, name, after);
  await expect(collectProfile(profile, path)).rejects.toThrow("incomplete connector path evidence");
  packets.slot1.Received = packets.wss.Received = 0;
  await json(path, name, after);
  await expect(collectProfile(profile, path)).rejects.toThrow("incomplete wss path evidence");
});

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
  const control = await traffic(path, "direct", 128, 30, 4);
  await traffic(path, "tunnel", 128, 30, 4);
  const requests = join(path, control.requests_file);
  const lines = (await readFile(requests, "utf8")).trim().split("\n");
  await writeFile(requests, lines.slice(1).join("\n") + "\n");
  await json(path, "direct-visitors", [
    {
      ...control,
      bytes: control.bytes - 32768,
      completed: control.completed - 1,
      successes: control.successes - 1,
      missed: 1,
    },
  ]);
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
  const metrics = await collectProfile(profile, path);
  expect(metrics["mixed.upload"]).toBe(4_000_000 / 2 ** 20);
  expect(metrics["mixed.failures.direct"]).toBe(1);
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
