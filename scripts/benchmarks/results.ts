import { z } from "zod";
import {
  benchmarkHistorySchema,
  benchmarkMetrics,
  benchmarkRunSchema,
  benchmarkSeries,
  benchmarkSummary,
  inSuiteTwo,
  type BenchmarkHistory,
  type BenchmarkRun,
} from "./schema.ts";

export function isMainBenchmarkRun(ref: string | undefined, event: string | undefined): boolean {
  return (
    ref === "refs/heads/main" && ["push", "schedule", "workflow_dispatch"].includes(event ?? "")
  );
}

export const benchmarkComparisonSchema = z.strictObject({
  commit: z.string().regex(/^[a-f0-9]{40}$/),
  baseline: z
    .string()
    .regex(/^[a-f0-9]{40}$/)
    .optional(),
  regressions: z.array(z.string().max(2000)).max(benchmarkMetrics.length),
  enforced: z.boolean(),
});

export function median(values: readonly number[]): number {
  if (values.length === 0 || values.some((value) => !Number.isFinite(value) || value < 0)) {
    throw new Error("benchmark samples must be finite nonnegative numbers");
  }
  const sorted = values.toSorted((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const upper = sorted[middle];
  const lower = sorted[middle - 1];
  if (upper === undefined) throw new Error("benchmark samples are empty");
  if (sorted.length % 2 === 1) return upper;
  if (lower === undefined) throw new Error("benchmark samples have no middle pair");
  return (lower + upper) / 2;
}

export function summarizeSamples(id: string, values: readonly number[]): number {
  return benchmarkSummary(id, values);
}

// the relay fault deliberately interrupts traffic. all ordinary offers, including
// those to the plain control, must complete even without a performance baseline.
export function failedOffers(metrics: Record<string, number>): string[] {
  return Object.keys(metrics).filter(
    (id) => id.includes(".failures") && id !== "relay.failures" && (metrics[id] ?? 0) > 0,
  );
}

export function compareBenchmarks(
  candidate: BenchmarkRun,
  history: BenchmarkHistory,
  threshold = 10,
): { baseline: BenchmarkHistory["runs"][number] | undefined; regressions: string[] } {
  benchmarkRunSchema.parse(candidate);
  benchmarkHistorySchema.parse(history);
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
    throw new Error("benchmark regression threshold must be between 0 and 100");
  }
  const series = benchmarkSeries(candidate);
  const previous = history.runs.filter((run) => run.passed && run.commit !== candidate.commit);
  // keep the original gates active until the first passing extended run.
  const legacy = benchmarkSeries({ ...candidate, suite_version: 2 });
  const baseline =
    previous.findLast((run) => benchmarkSeries(run) === series) ??
    previous.findLast((run) => benchmarkSeries(run) === legacy);
  const unhealthy = new Set(failedOffers(candidate.metrics));
  const failures = [...unhealthy].map(
    (id) => `${id}: ${candidate.metrics[id]} failed or missed offers (requires zero)`,
  );
  if (candidate.metrics["load.rate"] === 0)
    failures.push("load.rate: no tested rate met the zero-error, 250 ms p99 limit");
  if (!baseline) return { baseline, regressions: failures };
  const regressions = benchmarkMetrics.flatMap((metric) => {
    if (!metric.gate || unhealthy.has(metric.id)) return [];
    if (baseline.suite_version === 2 && !inSuiteTwo(metric.id)) return [];
    const before = baseline.metrics[metric.id];
    const after = candidate.metrics[metric.id];
    if (before === undefined || after === undefined) {
      throw new Error(`missing benchmark: ${metric.id}`);
    }
    const difference = metric.better === "lower" ? after - before : before - after;
    if (difference <= metric.floor || difference <= (before * threshold) / 100) return [];
    const change = before === 0 ? "from zero" : `${((difference / before) * 100).toFixed(1)}%`;
    return [
      `${metric.id}: ${before.toFixed(3)} → ${after.toFixed(3)} ${metric.unit} (${change} worse)`,
    ];
  });
  return { baseline, regressions: [...failures, ...regressions] };
}

export function appendBenchmark(
  history: BenchmarkHistory,
  run: BenchmarkRun,
  passed: boolean,
): BenchmarkHistory {
  // rerunning a commit replaces only that commit's entry in the same environment.
  const series = benchmarkSeries(run);
  return benchmarkHistorySchema.parse({
    schema_version: 2,
    runs: [
      ...history.runs.filter(
        (previous) => previous.commit !== run.commit || benchmarkSeries(previous) !== series,
      ),
      { ...run, passed },
    ]
      .toSorted((a, b) => a.measured_at.localeCompare(b.measured_at))
      .slice(-200),
  });
}
