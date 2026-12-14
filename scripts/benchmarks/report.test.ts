import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { dailyFailureBody } from "../ci/daily-failure.ts";
import { run } from "./fixture.ts";
import { benchmarkFailureReport, readBenchmarkFailures } from "./report.ts";

const directories: string[] = [];
afterEach(() => {
  for (const path of directories.splice(0)) rmSync(path, { recursive: true });
});
function directory() {
  const path = mkdtempSync(join(tmpdir(), "tnl-benchmark-report-"));
  directories.push(path);
  return path;
}

test("reports setup, incomplete suites, and timeouts without inventing complete results", () => {
  const path = directory();
  expect(readBenchmarkFailures(path)[0]?.detail).toContain("No profile log");
  writeFileSync(join(path, "1-stability.log"), "private fixture log, never copied into the issue");
  const failures = readBenchmarkFailures(path);
  expect(failures[0]?.detail).toContain("1-stability.log");
  const body = dailyFailureBody(
    benchmarkFailureReport,
    "https://github.com/owner/repo/actions/runs/1",
    "a".repeat(40),
    failures,
    "Performance: timed_out",
  );
  expect(body).toContain("timed_out");
  expect(body).toContain("task bench RESULTS=");
  expect(body).toContain("Partial measurements");
  expect(body).not.toContain("private fixture log");
});

test("reports enforced and report-only regressions without changing their budget", () => {
  const path = directory();
  writeFileSync(join(path, "run.json"), JSON.stringify(run()));
  for (const enforced of [true, false]) {
    writeFileSync(
      join(path, "comparison.json"),
      JSON.stringify({
        commit: run().commit,
        enforced,
        failures: ["postgres.failures.tunnel: 1 failed or missed offers (requires zero)"],
        regressions: ["web32.request.p95.quic: 12% worse"],
      }),
    );
    expect(readBenchmarkFailures(path)).toEqual([
      {
        target: "Benchmark correctness failure",
        detail: "postgres.failures.tunnel: 1 failed or missed offers (requires zero)",
      },
      {
        target: enforced ? "Benchmark regression" : "Report-only benchmark comparison",
        detail: "web32.request.p95.quic: 12% worse",
      },
    ]);
  }
});

test("retains complete measurements when comparison or publication failed", () => {
  const path = directory();
  writeFileSync(join(path, "run.json"), JSON.stringify(run()));
  expect(readBenchmarkFailures(path)[0]?.target).toBe("Comparison or publication failed");
  writeFileSync(
    join(path, "comparison.json"),
    JSON.stringify({
      commit: run().commit,
      enforced: false,
      failures: [],
      regressions: [],
    }),
  );
  expect(readBenchmarkFailures(path)[0]?.detail).toContain("complete measurement");
  writeFileSync(
    join(path, "comparison.json"),
    JSON.stringify({
      commit: "b".repeat(40),
      enforced: false,
      failures: [],
      regressions: [],
    }),
  );
  expect(() => readBenchmarkFailures(path)).toThrow("different commit");
});
