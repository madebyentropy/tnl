import { z } from "zod";
import {
  benchmarkHistorySchema,
  benchmarkMetrics,
  benchmarkRunSchema,
  benchmarkSeries,
  benchmarkSummary,
  primaryBenchmarkIds,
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
  failures: z.array(z.string().max(2000)).max(benchmarkMetrics.length),
  regressions: z.array(z.string().max(2000)).max(primaryBenchmarkIds.size),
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

export function primaryMeasurements(
  metrics: Record<string, number>,
  observations: Record<string, number[]>,
): string[] {
  const rows = benchmarkMetrics.flatMap(({ id, unit, aggregate }) => {
    const value = metrics[id];
    const samples = observations[id];
    if (!primaryBenchmarkIds.has(id) || value === undefined || !samples) return [];
    const values = samples.map((n) => n.toFixed(3)).join(", ");
    return [`| \`${id}\` | ${value.toFixed(3)} ${unit} | ${aggregate} | ${values} |`];
  });
  return rows.length
    ? ["", "| Measurement | Result | Summary | Samples |", "| --- | ---: | --- | --- |", ...rows]
    : [];
}

// the relay fault deliberately interrupts traffic. all ordinary offers, including
// those to the plain control, must complete even without a performance baseline.
export function correctnessFailures(metrics: Record<string, number>): string[] {
  const failures = Object.entries(metrics).flatMap(([id, value]) =>
    id.includes(".failures") && id !== "relay.failures" && value > 0
      ? [`${id}: ${value} failed or missed offers (requires zero)`]
      : [],
  );
  if (metrics["load.rate"] === 0)
    failures.push("load.rate: no tested rate met the zero-error, 250 ms p99 limit");
  return failures;
}

export function compareBenchmarks(candidate: BenchmarkRun, history: BenchmarkHistory) {
  benchmarkRunSchema.parse(candidate);
  benchmarkHistorySchema.parse(history);
  const series = benchmarkSeries(candidate);
  const baseline = history.runs.findLast(
    (run) => run.passed && run.commit !== candidate.commit && benchmarkSeries(run) === series,
  );
  const failures = correctnessFailures(candidate.metrics);
  if (!baseline) return { baseline, failures, regressions: [] };
  const regressions = benchmarkMetrics.flatMap((metric) => {
    if (!primaryBenchmarkIds.has(metric.id)) return [];
    const before = baseline.metrics[metric.id];
    const after = candidate.metrics[metric.id];
    if (before === undefined || after === undefined) {
      throw new Error(`missing benchmark: ${metric.id}`);
    }
    const difference = metric.better === "lower" ? after - before : before - after;
    if (difference <= before / 10) return [];
    const change = before === 0 ? "from zero" : `${((difference / before) * 100).toFixed(1)}%`;
    return [
      `${metric.id}: ${before.toFixed(3)} → ${after.toFixed(3)} ${metric.unit} (${change} worse)`,
    ];
  });
  return { baseline, failures, regressions };
}

export function appendBenchmark(
  history: BenchmarkHistory,
  run: BenchmarkRun,
  passed: boolean,
): BenchmarkHistory {
  // publishing the same artifact is idempotent. keep distinct attempts, even
  // for the same commit, so an unsuccessful measurement cannot disappear.
  const series = benchmarkSeries(run);
  return benchmarkHistorySchema.parse({
    schema_version: 2,
    runs: [
      ...history.runs.filter(
        (previous) =>
          previous.commit !== run.commit ||
          previous.measured_at !== run.measured_at ||
          benchmarkSeries(previous) !== series,
      ),
      { ...run, passed },
    ]
      .toSorted((a, b) => a.measured_at.localeCompare(b.measured_at))
      .slice(-200),
  });
}
