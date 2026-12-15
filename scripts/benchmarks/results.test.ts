import { describe, expect, test } from "vitest";

import {
  appendBenchmark,
  compareBenchmarks,
  isMainBenchmarkRun,
  median,
  primaryMeasurements,
  summarizeSamples,
} from "./results.ts";
import { run, setMetric } from "./fixture.ts";
import {
  benchmarkHistorySchema,
  benchmarkMetrics,
  benchmarkProfiles,
  benchmarkRunSchema,
  benchmarkSeries,
  diagnosticSchema,
  primaryBenchmarkIds,
  profileMetrics,
} from "./schema.ts";

test("scheduled and manual main runs can initialize a reference, never PRs or other branches", () => {
  for (const event of ["push", "schedule", "workflow_dispatch"]) {
    expect(isMainBenchmarkRun("refs/heads/main", event)).toBe(true);
    expect(isMainBenchmarkRun("refs/heads/other", event)).toBe(false);
  }
  expect(isMainBenchmarkRun("refs/heads/main", "pull_request")).toBe(false);
  expect(isMainBenchmarkRun(undefined, undefined)).toBe(false);
});

test("uses medians and rejects missing or invalid samples", () => {
  expect(median([100, 10, 11, 12, 1000])).toBe(12);
  expect(median([1, 4])).toBe(2.5);
  for (const values of [[], [NaN], [Infinity], [-1]]) expect(() => median(values)).toThrow();
});

test("retains failures and recovery tails instead of hiding them in a median", () => {
  expect(summarizeSamples("relay.failures", [0, 0, 1])).toBe(1);
  expect(summarizeSamples("control.failures", [0, 1, 2])).toBe(3);
  expect(summarizeSamples("relay.repair", [10, 11, 1000])).toBe(1000);
  expect(summarizeSamples("load.rate", [256, 128, 256])).toBe(128);
  expect(summarizeSamples("web128.new.p95.quic", [100, 10, 11, 12, 1000])).toBe(12);
  expect(() => summarizeSamples("made_up", [1, 2, 3])).toThrow("unknown benchmark");
});

test("the job summary shows every primary sample and marks the worst recovery", () => {
  const { metrics, observations } = run();
  observations["udp-auto.recovery"] = [10, 11, 100];
  const rows = primaryMeasurements(metrics, observations);
  expect(rows.filter((row) => row.startsWith("| `"))).toHaveLength(37);
  expect(rows).toContain("| `udp-auto.recovery` | 100.000 ms | max | 10.000, 11.000, 100.000 |");
});

test("direct and both forced UDP relay paths gate either reference tier", () => {
  expect(primaryBenchmarkIds.size).toBe(37);
  for (const tier of ["nightly", "full"] as const) {
    const baseline = run("a", 100, tier);
    const history = appendBenchmark({ schema_version: 2, runs: [] }, baseline, true);
    const candidate = run("b", 100, tier);
    for (const { id, better } of benchmarkMetrics) {
      if (!(id in candidate.metrics) || id.includes(".failures")) continue;
      setMetric(candidate, id, better === "lower" ? 111 : 89);
    }
    const { regressions, failures } = compareBenchmarks(candidate, history);
    expect(failures).toEqual([]);
    expect(new Set(regressions.map((message) => message.split(":")[0]))).toEqual(
      primaryBenchmarkIds,
    );
  }
});

test("requires every metric exactly once in a complete run", () => {
  expect(new Set(benchmarkMetrics.map((metric) => metric.id)).size).toBe(848);
  const candidate = run();
  expect(Object.keys(candidate.metrics)).toHaveLength(202);
  expect(candidate.metrics).not.toHaveProperty(["load.rate"]);
  delete candidate.metrics["web32.p95.quic"];
  expect(() => benchmarkRunSchema.parse(candidate)).toThrow("missing benchmark");
  expect(() =>
    benchmarkRunSchema.parse({ ...run(), metrics: { ...run().metrics, made_up: 1 } }),
  ).toThrow("unknown benchmark");
  expect(() => benchmarkRunSchema.parse({ ...run(), commit: "not-a-commit" })).toThrow();
  expect(() => benchmarkHistorySchema.parse({ schema_version: 1, runs: [] })).toThrow();
  expect(() => benchmarkRunSchema.parse({ ...run(), observations: {} })).toThrow(
    "incomplete repetitions",
  );
  expect(() => benchmarkRunSchema.parse({ ...run(), samples: 5 })).toThrow();
  expect(() => benchmarkRunSchema.parse({ ...run(), tier: "full" })).toThrow("missing benchmark");
  expect(() => benchmarkRunSchema.parse({ ...run("b", 100, "full"), tier: "nightly" })).toThrow(
    "unknown benchmark",
  );
  const inconsistent = run();
  inconsistent.metrics["web32.p95.quic"] = 99;
  expect(() => benchmarkRunSchema.parse(inconsistent)).toThrow(
    "summary does not match repetitions",
  );
});

test("quick and single workloads require complete evidence but cannot seed history", () => {
  const full = run("a", 100, "full");
  for (const profile of [undefined, "udp-relay-only", "web256"]) {
    const profiles = profile ? [profile] : benchmarkProfiles.quick;
    const metrics = profileMetrics(profiles);
    const result = diagnosticSchema(profile).parse({
      ...full,
      tier: profile ? "profile" : "quick",
      profiles,
      samples: 1,
      metrics: Object.fromEntries(metrics.map(({ id }) => [id, full.observations[id]?.[0]])),
      observations: Object.fromEntries(
        metrics.map(({ id }) => [id, full.observations[id]?.slice(0, 1)]),
      ),
    });
    if (!profile) expect(Object.keys(result.metrics)).toHaveLength(121);
    expect(benchmarkRunSchema.safeParse(result).success).toBe(false);
    expect(
      benchmarkHistorySchema.safeParse({ schema_version: 2, runs: [{ ...result, passed: true }] })
        .success,
    ).toBe(false);
    expect(() => diagnosticSchema(profile).parse({ ...result, observations: {} })).toThrow(
      "incomplete repetitions",
    );
  }
});

test("keeps exact suites 2 through 4 without using them for suite 5 comparisons", () => {
  const { tier, ...previous } = run("a", 100, "full");
  for (const id of Object.keys(previous.metrics)) {
    if (/^(ingress-|udp-(udp|wss)-)/.test(id) || /(_gib|_dropped|\.throttled)$/.test(id)) {
      delete previous.metrics[id];
      delete previous.observations[id];
    }
  }
  expect(Object.keys(previous.metrics)).toHaveLength(334);
  const extended = { ...previous, suite_version: 3, passed: true };
  const fourth = { ...extended, suite_version: 4, tier };
  const nightly = { ...structuredClone(fourth), tier: "nightly" };
  for (const id of Object.keys(nightly.metrics)) {
    if (!/^(web32|web256|postgres|udp-auto|load)\./.test(id) || id === "load.rate") {
      delete nightly.metrics[id];
      delete nightly.observations[id];
    }
  }
  expect(Object.keys(nightly.metrics)).toHaveLength(88);
  const legacy = { ...structuredClone(extended), suite_version: 2 };
  for (const id of Object.keys(legacy.metrics)) {
    if (id.startsWith("udp-") || id === "mixed.failures.direct") {
      delete legacy.metrics[id];
      delete legacy.observations[id];
    }
  }
  expect(Object.keys(legacy.metrics)).toHaveLength(133);
  const history = benchmarkHistorySchema.parse({
    schema_version: 2,
    runs: [legacy, extended, fourth, nightly],
  });
  expect(() =>
    benchmarkHistorySchema.parse({ schema_version: 2, runs: [{ ...nightly, tier: "full" }] }),
  ).toThrow("missing benchmark");
  expect(() =>
    benchmarkHistorySchema.parse({ schema_version: 2, runs: [{ ...fourth, tier: "nightly" }] }),
  ).toThrow("unknown benchmark");
  expect(() =>
    benchmarkHistorySchema.parse({
      schema_version: 2,
      runs: [{ ...legacy, suite_version: 3 }],
    }),
  ).toThrow("missing benchmark: udp-auto");
  const candidate = run("b");
  setMetric(candidate, "web32.request.p95.wss", 113.5);
  setMetric(candidate, "udp-auto.echo.256.16.failures.udp", 1);
  const comparison = compareBenchmarks(candidate, history);
  expect(comparison.baseline).toBeUndefined();
  expect(comparison.failures).toEqual([expect.stringContaining("requires zero")]);
  expect(compareBenchmarks(run("b", 100, tier), history).baseline).toBeUndefined();
  const withNightly = appendBenchmark(history, run("c"), true);
  expect(withNightly.runs.slice(0, 4)).toEqual([legacy, extended, fourth, nightly]);
  expect(compareBenchmarks(run("d", 100, tier), withNightly).baseline).toBeUndefined();
  const both = appendBenchmark(withNightly, run("c", 200, tier), true);
  expect(both.runs).toHaveLength(6);
  expect(compareBenchmarks(candidate, both).regressions).toEqual([
    expect.stringContaining("web32.request.p95.wss"),
  ]);
});

describe("the ten-percent gate", () => {
  const history = appendBenchmark({ schema_version: 2, runs: [] }, run(), true);
  test("passes unchanged code and improvements", () => {
    const candidate = run("b");
    setMetric(candidate, "web32.request.p95.quic", 90);
    setMetric(candidate, "udp-auto.stream.b.16.udp", 120);
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
  });
  test("fails slower latency and lower throughput, but allows exactly ten percent", () => {
    const candidate = run("b");
    setMetric(candidate, "web32.request.p95.quic", 110);
    setMetric(candidate, "udp-auto.stream.b.16.udp", 90);
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
    setMetric(candidate, "web32.request.p95.quic", 111);
    setMetric(candidate, "udp-auto.stream.b.16.udp", 89);
    expect(compareBenchmarks(candidate, history).regressions).toHaveLength(2);
  });
  test("detects regressions from zero without dividing by zero", () => {
    const previous = run();
    setMetric(previous, "udp-auto.recovery", 0);
    const baseline = appendBenchmark({ schema_version: 2, runs: [] }, previous, true);
    const candidate = run("b");
    setMetric(candidate, "udp-auto.recovery", 1);
    expect(compareBenchmarks(candidate, baseline).regressions).toContainEqual(
      expect.stringContaining("from zero"),
    );
  });
  test("does not turn a failed main run into the next baseline", () => {
    const failed = run("b", 120);
    const next = appendBenchmark(history, failed, false);
    expect(compareBenchmarks(run("c", 125), next).baseline?.commit).toBe("a".repeat(40));
  });
  test("a first main reference cannot pass with ordinary application failures", () => {
    const candidate = run();
    setMetric(candidate, "web32.failures.tunnel", 1);
    expect(compareBenchmarks(candidate, { schema_version: 2, runs: [] }).failures).toEqual([
      expect.stringContaining("requires zero"),
    ]);
  });
  test("an empty passing load ladder cannot become the first baseline", () => {
    const candidate = run("a", 100, "full");
    setMetric(candidate, "load.rate", 0);
    expect(compareBenchmarks(candidate, { schema_version: 2, runs: [] }).failures).toEqual([
      expect.stringContaining("no tested rate met"),
    ]);
  });
  test("reruns compare with the previous commit, not their own saved result", () => {
    const previous = appendBenchmark(history, run("b"), true);
    expect(compareBenchmarks(run("b", 120), previous).baseline?.commit).toBe("a".repeat(40));
  });
  test("does not compare different machines or toolchains", () => {
    for (const field of [
      "cpu",
      "os_version",
      "go_version",
      "docker_version",
      "docker_kernel",
    ] as const) {
      const candidate = run("b");
      candidate.runner[field] += "-changed";
      expect(compareBenchmarks(candidate, history).baseline).toBeUndefined();
      expect(benchmarkSeries(candidate)).not.toBe(benchmarkSeries(run()));
    }
  });
  test("environment comparison does not depend on JSON property order", () => {
    const candidate = run("b");
    const { docker_kernel, ...other } = candidate.runner;
    candidate.runner = { docker_kernel, ...other };
    expect(compareBenchmarks(candidate, history).baseline?.commit).toBe("a".repeat(40));
  });
  test("a different runtime image needs a new reference", () => {
    const candidate = run("b");
    candidate.runner.runtime_image = `sha256:${"b".repeat(64)}`;
    expect(compareBenchmarks(candidate, history).baseline).toBeUndefined();
  });
  test("keeps control and scheduled latency separate from request handling", () => {
    const candidate = run("b");
    setMetric(candidate, "web32.request.p95.direct", 200);
    setMetric(candidate, "web32.p95.quic", 200);
    setMetric(candidate, "web32.queue.p95.quic", 200);
    setMetric(candidate, "load.cpu.relay", 200);
    setMetric(candidate, "udp-auto.stream.u.16.tcp", 10);
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
  });
});

test("publishing is idempotent and later attempts preserve failed measurements", () => {
  const first = appendBenchmark({ schema_version: 2, runs: [] }, run(), true);
  const second = appendBenchmark(first, run("b"), false);
  const rerun = appendBenchmark(second, run("b"), false);
  expect(rerun.runs).toHaveLength(2);
  expect(rerun.runs[0]?.commit).toBe("a".repeat(40));
  expect(rerun.runs[1]?.passed).toBe(false);
  const next = appendBenchmark(
    rerun,
    { ...run("b"), measured_at: "2026-12-11T00:00:00.000Z" },
    true,
  );
  expect(next.runs.map(({ passed }) => passed)).toEqual([true, false, true]);
});
