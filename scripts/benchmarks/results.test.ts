import { describe, expect, test } from "vitest";

import { appendBenchmark, compareBenchmarks, median, summarizeSamples } from "./results.ts";
import { run } from "./fixture.ts";
import {
  benchmarkHistorySchema,
  benchmarkMetrics,
  benchmarkRunSchema,
  benchmarkSeries,
} from "./schema.ts";

test("uses medians and rejects missing or invalid samples", () => {
  expect(median([100, 10, 11, 12, 1000])).toBe(12);
  expect(median([1, 4])).toBe(2.5);
  for (const values of [[], [NaN], [Infinity], [-1]]) expect(() => median(values)).toThrow();
});

test("retains every failed recovery probe instead of hiding an outlier", () => {
  expect(summarizeSamples("recovery.failures.quic", [0, 0, 1, 0, 0])).toBe(1);
  expect(summarizeSamples("recovery.failures.wss", [0, 1, 2, 0, 0])).toBe(3);
  expect(summarizeSamples("http.new.p95.quic", [100, 10, 11, 12, 1000])).toBe(12);
});

test("requires every metric exactly once in a complete run", () => {
  expect(new Set(benchmarkMetrics.map((metric) => metric.id)).size).toBe(benchmarkMetrics.length);
  const candidate = run();
  delete candidate.metrics["publish.ready.quic"];
  expect(() => benchmarkRunSchema.parse(candidate)).toThrow("missing benchmark");
  expect(() =>
    benchmarkRunSchema.parse({ ...run(), metrics: { ...run().metrics, made_up: 1 } }),
  ).toThrow("unknown benchmark");
  expect(() => benchmarkRunSchema.parse({ ...run(), commit: "not-a-commit" })).toThrow();
  expect(() => benchmarkHistorySchema.parse({ schema_version: 2, runs: [] })).toThrow();
});

describe("the ten-percent gate", () => {
  const history = appendBenchmark({ schema_version: 1, runs: [] }, run(), true);
  test("passes unchanged code and improvements", () => {
    const candidate = run("b");
    candidate.metrics["publish.ready.quic"] = 90;
    candidate.metrics["transfer.download.quic"] = 120;
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
  });
  test("fails slower latency and lower throughput, but allows exactly ten percent", () => {
    const candidate = run("b");
    candidate.metrics["publish.ready.quic"] = 110;
    candidate.metrics["transfer.download.quic"] = 90;
    expect(compareBenchmarks(candidate, history).regressions).toEqual([]);
    candidate.metrics["publish.ready.quic"] = 111;
    candidate.metrics["transfer.download.quic"] = 89;
    expect(compareBenchmarks(candidate, history).regressions).toHaveLength(2);
  });
  test("detects regressions from zero without dividing by zero", () => {
    const previous = run();
    previous.metrics["recovery.failures.quic"] = 0;
    const baseline = appendBenchmark({ schema_version: 1, runs: [] }, previous, true);
    const candidate = run("b");
    candidate.metrics["recovery.failures.quic"] = 1;
    expect(compareBenchmarks(candidate, baseline).regressions).toContainEqual(
      expect.stringContaining("from zero"),
    );
  });
  test("does not turn a failed main run into the next baseline", () => {
    const failed = run("b", 120);
    const next = appendBenchmark(history, failed, false);
    expect(compareBenchmarks(run("c", 125), next).baseline?.commit).toBe("a".repeat(40));
  });
  test("reruns compare with the previous commit, not their own saved result", () => {
    const previous = appendBenchmark(history, run("b"), true);
    expect(compareBenchmarks(run("b", 120), previous).baseline?.commit).toBe("a".repeat(40));
  });
  test("does not compare different machines or toolchains", () => {
    for (const field of ["cpu", "os_version", "go_version", "docker_version"] as const) {
      const candidate = run("b");
      candidate.runner[field] += "-changed";
      expect(compareBenchmarks(candidate, history).baseline).toBeUndefined();
      expect(benchmarkSeries(candidate)).not.toBe(benchmarkSeries(run()));
    }
  });
});

test("appending preserves unrelated history and makes reruns idempotent", () => {
  const first = appendBenchmark({ schema_version: 1, runs: [] }, run(), true);
  const second = appendBenchmark(first, run("b"), true);
  const rerun = appendBenchmark(second, run("b", 101), false);
  expect(rerun.runs).toHaveLength(2);
  expect(rerun.runs[0]?.commit).toBe("a".repeat(40));
  expect(rerun.runs[1]?.passed).toBe(false);
});
