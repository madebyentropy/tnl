import { benchmarkMetrics, benchmarkRunSchema, type BenchmarkRun } from "./schema.ts";

export function run(commit = "a", value = 100): BenchmarkRun {
  return benchmarkRunSchema.parse({
    commit: commit.repeat(40),
    measured_at: "2026-12-10T12:00:00.000Z",
    suite_version: 1,
    samples: 5,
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
    },
    metrics: Object.fromEntries(benchmarkMetrics.map((metric) => [metric.id, value])),
  });
}
