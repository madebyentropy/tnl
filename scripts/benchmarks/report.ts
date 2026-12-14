import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  reportDailyFailure,
  type DailyFailure,
  type DailyFailureReport,
} from "../ci/daily-failure.ts";
import { benchmarkComparisonSchema } from "./results.ts";
import { benchmarkRunSchema } from "./schema.ts";

function json(path: string): unknown {
  if (statSync(path).size > 1 << 20) throw new Error("benchmark report exceeds its size bound");
  return JSON.parse(readFileSync(path, "utf8"));
}

export function readBenchmarkFailures(directory: string): DailyFailure[] {
  const files = readdirSync(directory);
  const result = join(directory, "run.json");
  if (!existsSync(result)) {
    const latest = files
      .filter((name) => /^\d+-[a-z0-9-]+\.log$/.test(name))
      .toSorted(
        (a, b) => statSync(join(directory, b)).mtimeMs - statSync(join(directory, a)).mtimeMs,
      )[0];
    return [
      {
        target: "Incomplete benchmark suite",
        detail: `No complete run.json was produced.${latest ? ` Latest profile log: ${latest}.` : " No profile log was retained."} Check the run for setup failures, workload failures, timeouts, and cleanup failures. Partial measurements are not a complete reference.`,
      },
    ];
  }
  const run = benchmarkRunSchema.parse(json(result));
  const comparisonPath = join(directory, "comparison.json");
  if (existsSync(comparisonPath)) {
    const comparison = benchmarkComparisonSchema.parse(json(comparisonPath));
    if (comparison.commit !== run.commit)
      throw new Error("benchmark comparison has a different commit");
    if (comparison.failures.length || comparison.regressions.length)
      return [
        ...comparison.failures.map((detail) => ({
          target: "Benchmark correctness failure",
          detail,
        })),
        ...comparison.regressions.map((detail) => ({
          target: comparison.enforced ? "Benchmark regression" : "Report-only benchmark comparison",
          detail,
        })),
      ];
  }
  return [
    {
      target: "Comparison or publication failed",
      detail:
        "A complete measurement was retained. Check the comparison and history publishing jobs; do not rerun or discard the measurements just because publication failed.",
    },
  ];
}

export const benchmarkFailureReport: DailyFailureReport = {
  marker: "<!-- tnl-nightly-benchmark-failure:v1 -->",
  title: "Nightly benchmarks failed",
  campaign: "benchmark suite",
  jobPrefixes: ["Performance", "Publish benchmark history"],
  reproduction: [
    "Profile logs, partial repetitions, and any complete results are in the `benchmark-results-<attempt>` artifact.",
    "On a clean checkout with the pinned tools and Docker, reproduce the nightly suite with:",
    "",
    "```sh",
    "mise exec -- task bench RESULTS=bench-results/reproduce",
    "```",
    "",
    "Keep the original artifacts. Do not widen the 10% budget, drop observations, or publish incomplete measurements.",
  ],
};

if (import.meta.main)
  await reportDailyFailure(benchmarkFailureReport, () =>
    readBenchmarkFailures(process.argv[2] ?? ""),
  );
