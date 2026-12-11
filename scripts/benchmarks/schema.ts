import { z } from "zod";

export type BenchmarkMetric = {
  id: string;
  label: string;
};

export type BenchmarkChart = {
  id: string;
  label: string;
  unit: "ms" | "MiB/s" | "bytes" | "%" | "round trips" | "requests";
  better: "lower" | "higher";
  floor?: number;
  series: readonly BenchmarkMetric[];
};

export const benchmarkGroups: readonly {
  id: string;
  title: string;
  charts: readonly BenchmarkChart[];
}[] = [
  {
    id: "publishing",
    title: "publishing",
    charts: [
      {
        id: "publish.ready",
        label: "time to ready",
        unit: "ms",
        better: "lower",
        series: transports("publish.ready"),
      },
    ],
  },
  {
    id: "http",
    title: "http",
    charts: latencyCharts("http"),
  },
  {
    id: "connector",
    title: "postgresql connector",
    charts: latencyCharts("postgres"),
  },
  {
    id: "transfers",
    title: "transfers",
    charts: (["download", "upload"] as const).map((direction) => ({
      id: `transfer.${direction}`,
      label: direction,
      unit: "MiB/s",
      better: "higher",
      series: transports(`transfer.${direction}`),
    })),
  },
  {
    id: "resources",
    title: "native process resources",
    charts: (["idle", "active"] as const).flatMap((phase): BenchmarkChart[] => [
      {
        id: `resources.${phase}.heap`,
        label: `${phase} · live go heap`,
        unit: "bytes",
        better: "lower",
        series: transports(`resources.${phase}.heap`),
      },
      {
        id: `resources.${phase}.cpu`,
        label: `${phase} · process cpu`,
        unit: "%",
        better: "lower",
        floor: 1,
        series: transports(`resources.${phase}.cpu`),
      },
    ]),
  },
  {
    id: "control",
    title: "control",
    charts: (["startup", "renewal", "watch"] as const).flatMap((operation): BenchmarkChart[] => [
      {
        id: `control.${operation}.latency`,
        label: `${operation} · per-service time`,
        unit: "ms",
        better: "lower",
        series: populations(`control.${operation}.latency`),
      },
      {
        id: `control.${operation}.exchanges`,
        label: `${operation} · round trips per service`,
        unit: "round trips",
        better: "lower",
        series: populations(`control.${operation}.exchanges`),
      },
    ]),
  },
  {
    id: "recovery",
    title: "relay recovery",
    charts: [
      {
        id: "recovery.redundancy",
        label: "time to restore two publisher connections",
        unit: "ms",
        better: "lower",
        series: transports("recovery.redundancy"),
      },
      {
        id: "recovery.failures",
        label: "failed requests during relay loss",
        unit: "requests",
        better: "lower",
        series: transports("recovery.failures"),
      },
    ],
  },
];

function transports(prefix: string): BenchmarkMetric[] {
  return [
    { id: `${prefix}.quic`, label: "QUIC" },
    { id: `${prefix}.wss`, label: "WSS" },
  ];
}

function populations(prefix: string): BenchmarkMetric[] {
  return [1, 32].map((count) => ({
    id: `${prefix}.${count}`,
    label: `${count} service${count === 1 ? "" : "s"}`,
  }));
}

function latencyCharts(prefix: string): BenchmarkChart[] {
  return (["new", "reused"] as const).flatMap((connection) =>
    (["p95", "p50"] as const).map((percentile) => ({
      id: `${prefix}.${connection}.${percentile}`,
      label: `${connection === "new" ? "new" : "reused"} connections · ${percentile}`,
      unit: "ms",
      better: "lower",
      series: transports(`${prefix}.${connection}.${percentile}`),
    })),
  );
}

export const benchmarkMetrics = benchmarkGroups.flatMap((group) =>
  group.charts.flatMap((chart) =>
    chart.series.map((series) => ({
      ...series,
      unit: chart.unit,
      better: chart.better,
      floor: chart.floor ?? 0,
    })),
  ),
);

const valuesSchema = z
  .record(z.string(), z.number().finite().nonnegative())
  .superRefine((values, context) => {
    const expected = new Set(benchmarkMetrics.map((metric) => metric.id));
    for (const id of Object.keys(values)) {
      if (!expected.delete(id)) {
        context.addIssue({ code: "custom", message: `unknown benchmark: ${id}` });
      }
    }
    for (const id of expected) {
      context.addIssue({ code: "custom", message: `missing benchmark: ${id}` });
    }
  });

export const benchmarkRunSchema = z.strictObject({
  commit: z.string().regex(/^[a-f0-9]{40}$/),
  measured_at: z.iso.datetime(),
  suite_version: z.literal(1),
  samples: z.number().int().min(3).max(15),
  runner: z.strictObject({
    name: z.string().min(1).max(120),
    os: z.enum(["darwin", "linux"]),
    arch: z.enum(["arm64", "amd64"]),
    cpu: z.string().min(1).max(200),
    memory_bytes: z.number().int().positive(),
    os_version: z.string().min(1).max(200),
    go_version: z.string().min(1).max(100),
    docker_version: z.string().min(1).max(100),
    docker_cpus: z.number().int().positive(),
    docker_memory_bytes: z.number().int().positive(),
  }),
  metrics: valuesSchema,
});

export const benchmarkHistorySchema = z.strictObject({
  schema_version: z.literal(1),
  runs: z.array(benchmarkRunSchema.extend({ passed: z.boolean() })).max(2000),
});

export type BenchmarkRun = z.infer<typeof benchmarkRunSchema>;
export type BenchmarkHistory = z.infer<typeof benchmarkHistorySchema>;

export const benchmarkHistoryURL =
  "https://raw.githubusercontent.com/madebyentropy/tnl/refs/heads/0xcadams/benchmark-results/results.json";

export function benchmarkSeries(run: BenchmarkRun): string {
  return JSON.stringify([run.suite_version, run.samples, run.runner]);
}
