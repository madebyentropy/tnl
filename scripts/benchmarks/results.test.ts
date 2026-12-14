import { describe, expect, test } from "vitest";

import {
  appendBenchmark,
  compareBenchmarks,
  isMainBenchmarkRun,
  median,
  summarizeSamples,
} from "./results.ts";
import { run, setMetric } from "./fixture.ts";
import {
  benchmarkHistorySchema,
  benchmarkMetrics,
  benchmarkRunSchema,
  benchmarkSeries,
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

test("keeps scheduled latency gated while separating request handling from generator delay", () => {
  expect(benchmarkMetrics.find((metric) => metric.id === "web128.p95.quic")?.gate).toBe(true);
  expect(benchmarkMetrics.find((metric) => metric.id === "web128.request.p95.quic")?.gate).toBe(
    true,
  );
  expect(benchmarkMetrics.find((metric) => metric.id === "web128.queue.p95.quic")?.gate).toBe(
    false,
  );
});

test("requires every metric exactly once in a complete run", () => {
  expect(new Set(benchmarkMetrics.map((metric) => metric.id)).size).toBe(benchmarkMetrics.length);
  const candidate = run();
  delete candidate.metrics["web128.p95.quic"];
  expect(() => benchmarkRunSchema.parse(candidate)).toThrow("missing benchmark");
  expect(() =>
    benchmarkRunSchema.parse({ ...run(), metrics: { ...run().metrics, made_up: 1 } }),
  ).toThrow("unknown benchmark");
  expect(() => benchmarkRunSchema.parse({ ...run(), commit: "not-a-commit" })).toThrow();
  expect(() => benchmarkHistorySchema.parse({ schema_version: 1, runs: [] })).toThrow();
  expect(() => benchmarkRunSchema.parse({ ...run(), observations: {} })).toThrow(
    "incomplete repetitions",
  );
  expect(() => benchmarkRunSchema.parse({ ...run(), samples: 5 })).toThrow(
    "incomplete repetitions",
  );
  const inconsistent = run();
  inconsistent.metrics["web128.p95.quic"] = 99;
  expect(() => benchmarkRunSchema.parse(inconsistent)).toThrow(
    "summary does not match repetitions",
  );
});

test("keeps suite 2 history and its gates while bootstrapping new metrics", () => {
  const legacy = { ...run(), passed: true, suite_version: 2 };
  for (const id of Object.keys(legacy.metrics)) {
    if (id.startsWith("udp-") || id === "mixed.failures.direct") {
      delete legacy.metrics[id];
      delete legacy.observations[id];
    }
  }
  expect(Object.keys(legacy.metrics)).toHaveLength(133);
  const history = benchmarkHistorySchema.parse({ schema_version: 2, runs: [legacy] });
  expect(() =>
    benchmarkRunSchema.parse({
      ...run(),
      metrics: legacy.metrics,
      observations: legacy.observations,
    }),
  ).toThrow("missing benchmark: udp-auto");
  const candidate = run("b");
  setMetric(candidate, "web32.request.p95.wss", 113.5);
  setMetric(candidate, "udp-auto.echo.256.16.failures.udp", 1);
  const comparison = compareBenchmarks(candidate, history);
  expect(comparison.baseline?.commit).toBe(legacy.commit);
  expect(comparison.regressions).toEqual([
    expect.stringContaining("requires zero"),
    expect.stringContaining("web32.request.p95.wss"),
  ]);
  const extended = appendBenchmark(history, candidate, false);
  expect(extended.runs[0]).toEqual(legacy);
  expect(compareBenchmarks(run("c"), extended).baseline?.commit).toBe(legacy.commit);
  const next = run("d");
  setMetric(next, "udp-prefer-direct.stream.b.16.udp", 89);
  expect(compareBenchmarks(next, appendBenchmark(extended, run("c"), true)).regressions).toEqual([
    expect.stringContaining("udp-prefer-direct.stream.b.16.udp"),
  ]);
});

describe("the ten-percent gate", () => {
  const history = appendBenchmark({ schema_version: 2, runs: [] }, run(), true);
  test("passes unchanged code and improvements", () => {
    const candidate = run("b");
    setMetric(candidate, "web128.p95.quic", 90);
    setMetric(candidate, "load.rate", 120);
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
  });
  test("fails slower latency and lower throughput, but allows exactly ten percent", () => {
    const candidate = run("b");
    setMetric(candidate, "web128.p95.quic", 110);
    setMetric(candidate, "load.rate", 90);
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
    setMetric(candidate, "web128.p95.quic", 111);
    setMetric(candidate, "load.rate", 89);
    expect(compareBenchmarks(candidate, history).regressions).toHaveLength(2);
  });
  test("detects regressions from zero without dividing by zero", () => {
    const previous = run();
    setMetric(previous, "relay.failures", 0);
    const baseline = appendBenchmark({ schema_version: 2, runs: [] }, previous, true);
    const candidate = run("b");
    setMetric(candidate, "relay.failures", 1);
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
    setMetric(candidate, "web128.failures.tunnel", 1);
    expect(compareBenchmarks(candidate, { schema_version: 2, runs: [] }).regressions).toEqual([
      expect.stringContaining("requires zero"),
    ]);
  });
  test("an empty passing load ladder cannot become the first baseline", () => {
    const candidate = run();
    setMetric(candidate, "load.rate", 0);
    expect(compareBenchmarks(candidate, { schema_version: 2, runs: [] }).regressions).toEqual([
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
  test("keeps noisy diagnostic measurements out of the gate", () => {
    const candidate = run("b");
    setMetric(candidate, "load.cpu.relay", 200);
    setMetric(candidate, "stability.memory.control", 1000);
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
  });
});

test("appending preserves unrelated history and makes reruns idempotent", () => {
  const first = appendBenchmark({ schema_version: 2, runs: [] }, run(), true);
  const second = appendBenchmark(first, run("b"), true);
  const rerun = appendBenchmark(second, run("b", 101), false);
  expect(rerun.runs).toHaveLength(2);
  expect(rerun.runs[0]?.commit).toBe("a".repeat(40));
  expect(rerun.runs[1]?.passed).toBe(false);
});
