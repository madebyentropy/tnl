import {
  benchmarkHistorySchema,
  benchmarkMetrics,
  benchmarkRunSchema,
  benchmarkSeries,
  type BenchmarkHistory,
  type BenchmarkRun,
} from "./schema.ts";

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
  const middle = median(values);
  // failures must not disappear into the median of otherwise healthy repetitions.
  return id.startsWith("recovery.failures.")
    ? values.reduce((sum, value) => sum + value, 0)
    : middle;
}

export function compareBenchmarks(
  candidate: BenchmarkRun,
  history: BenchmarkHistory,
  threshold = 10,
): { baseline: BenchmarkRun | undefined; regressions: string[] } {
  benchmarkRunSchema.parse(candidate);
  benchmarkHistorySchema.parse(history);
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
    throw new Error("benchmark regression threshold must be between 0 and 100");
  }
  const series = benchmarkSeries(candidate);
  const baseline = history.runs.findLast(
    (run) => run.passed && run.commit !== candidate.commit && benchmarkSeries(run) === series,
  );
  if (!baseline) return { baseline, regressions: [] };
  const regressions = benchmarkMetrics.flatMap((metric) => {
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
  return { baseline, regressions };
}

export function appendBenchmark(
  history: BenchmarkHistory,
  run: BenchmarkRun,
  passed: boolean,
): BenchmarkHistory {
  // rerunning a commit replaces only that commit's entry in the same environment.
  const series = benchmarkSeries(run);
  return benchmarkHistorySchema.parse({
    schema_version: 1,
    runs: [
      ...history.runs.filter(
        (previous) => previous.commit !== run.commit || benchmarkSeries(previous) !== series,
      ),
      { ...run, passed },
    ]
      .toSorted((a, b) => a.measured_at.localeCompare(b.measured_at))
      .slice(-2000),
  });
}
