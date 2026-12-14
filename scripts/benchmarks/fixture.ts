import {
  benchmarkMetrics,
  benchmarkProfiles,
  benchmarkRunSchema,
  benchmarkSummary,
  profileMetrics,
  type BenchmarkRun,
} from "./schema.ts";

export function run(
  commit = "a",
  value = 100,
  tier: BenchmarkRun["tier"] = "nightly",
): BenchmarkRun {
  const metrics = tier === "nightly" ? profileMetrics(benchmarkProfiles.nightly) : benchmarkMetrics;
  const observations = Object.fromEntries(
    metrics.map((metric) => {
      const observation = metric.id.includes(".failures") ? 0 : value;
      return [metric.id, [observation, observation, observation]];
    }),
  );
  return benchmarkRunSchema.parse({
    commit: commit.repeat(40),
    measured_at: "2026-12-10T12:00:00.000Z",
    suite_version: 4,
    tier,
    samples: 3,
    runner: {
      name: "reference-mac",
      os: "darwin",
      arch: "arm64",
      cpu: "Apple M4",
      memory_bytes: 32 * 2 ** 30,
      os_version: "26.1",
      go_version: "go1.27.4",
      docker_version: "29.9.3",
      docker_cpus: 8,
      docker_memory_bytes: 8 * 2 ** 30,
      docker_kernel: "6.12.0-linuxkit",
      runtime_image: `sha256:${"a".repeat(64)}`,
    },
    metrics: Object.fromEntries(
      metrics.map((metric) => [
        metric.id,
        benchmarkSummary(metric.id, observations[metric.id] ?? []),
      ]),
    ),
    observations,
  });
}

export function setMetric(run: BenchmarkRun, id: string, value: number) {
  run.observations[id] =
    benchmarkMetrics.find((metric) => metric.id === id)?.aggregate === "sum"
      ? [value, 0, 0]
      : [value, value, value];
  run.metrics[id] = value;
}
