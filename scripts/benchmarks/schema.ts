import { z } from "zod";

export type BenchmarkMetric = { id: string; label: string };
export type BenchmarkChart = {
  id: string;
  label: string;
  unit:
    | "ms"
    | "MiB/s"
    | "bytes"
    | "%"
    | "requests"
    | "requests/s"
    | "SQL commands/s"
    | "files"
    | "switches"
    | "streams";
  better: "lower" | "higher";
  gate?: boolean;
  aggregate?: "median" | "min" | "max" | "sum";
  floor?: number;
  series: readonly BenchmarkMetric[];
};

const paths = (prefix: string): BenchmarkMetric[] => [
  { id: `${prefix}.direct`, label: "Direct HTTPS" },
  { id: `${prefix}.quic`, label: "QUIC publisher connection" },
  { id: `${prefix}.wss`, label: "WSS publisher connection" },
];
const single = (id: string, label = "Through tnl"): BenchmarkMetric[] => [{ id, label }];
const roles = (prefix: string): BenchmarkMetric[] =>
  ["control", "ingress", "relay", "publisher"].map((role) => ({
    id: `${prefix}.${role}`,
    label: role,
  }));

function timingCharts(
  prefix: string,
  label: string,
  percent = 95,
  series: (prefix: string) => BenchmarkMetric[] = paths,
): BenchmarkChart[] {
  return [
    { part: ".request", label: "request start to completion", gate: true },
    { part: "", label: "scheduled start to completion", gate: true },
    { part: ".queue", label: "wait before request start", gate: false },
  ].map((timing) => ({
    id: `${prefix}${timing.part}.p${percent}`,
    label: `${label} · ${timing.label} · p${percent}`,
    unit: "ms",
    better: "lower",
    gate: timing.gate,
    series: series(`${prefix}${timing.part}.p${percent}`),
  }));
}

function connectorCharts(id: string, path: string, label: string): BenchmarkChart[] {
  const paths = (prefix: string) => [
    { id: `${prefix}.tcp`, label: "Plain TCP" },
    { id: `${prefix}.${path}`, label },
  ];
  const charts: BenchmarkChart[] = [];
  for (const workers of [1, 16]) {
    const sockets = workers === 1 ? "1 connection" : "16 connections";
    for (const size of [256, 65536]) {
      const prefix = `${id}.echo.${size}.${workers}`;
      const label = `${size === 256 ? "256 B" : "64 KiB"} echo, ${sockets}`;
      charts.push(...timingCharts(prefix, label, 95, paths), {
        id: `${prefix}.failures`,
        label: `${label} · failed or missed exchanges`,
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: paths(`${prefix}.failures`),
      });
    }
    for (const [direction, label] of [
      ["u", "Upload"],
      ["d", "Download"],
      ["b", "Full duplex, both directions combined"],
    ]) {
      const prefix = `${id}.stream.${direction}.${workers}`;
      charts.push({
        id: prefix,
        label: `${label}, ${sockets}`,
        unit: "MiB/s",
        better: "higher",
        series: paths(prefix),
      });
    }
  }
  for (const key of ["cpu", "memory"]) {
    charts.push({
      id: `${id}.${key}`,
      label: `64 KiB echo, 16 connections · ${key === "cpu" ? "CPU" : "peak sampled memory"}`,
      unit: key === "cpu" ? "%" : "bytes",
      better: "lower",
      gate: false,
      series: ["connector", "publisher"].map((role) => ({
        id: `${id}.${key}.${role}`,
        label: role,
      })),
    });
  }
  return charts;
}

export const benchmarkGroups: readonly {
  id: string;
  title: string;
  description: string;
  charts: readonly BenchmarkChart[];
}[] = [
  {
    id: "traffic",
    title: "application traffic",
    description:
      "Verified 32 KiB protected HTTP responses at fixed offered rates. Request time starts when the visitor begins the request; wait before that start is separate. Scheduled-to-completion time retains both. Rates are total, split evenly between QUIC and WSS publisher connections. Direct HTTPS is a control; internal forwarding keeps its normal transport policy.",
    charts: [
      ...[128, 32, 256].flatMap((rate) =>
        timingCharts(`web${rate}`, `${rate} requests/s, reused HTTPS connections`),
      ),
      ...timingCharts("web128", "128 requests/s, reused HTTPS connections", 99),
      ...timingCharts("web128.new", "128 requests/s, new HTTPS connection per request"),
      {
        id: "web128.new.failures",
        label: "128 new HTTPS connections/s · failed or missed requests",
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: [
          { id: "web128.new.failures.direct", label: "Direct HTTPS" },
          { id: "web128.new.failures.tunnel", label: "Through tnl" },
        ],
      },
      ...timingCharts("latency", "20 ms added publisher–relay RTT, direct UDP available"),
      ...timingCharts("loss", "0.1% publisher–relay packet loss, direct UDP available"),
      ...["web32", "web128", "web256", "latency", "loss"].map((id): BenchmarkChart => ({
        id: `${id}.failures`,
        label: `${id} · failed or missed requests`,
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: [
          { id: `${id}.failures.direct`, label: "Direct HTTPS" },
          { id: `${id}.failures.tunnel`, label: "Through tnl" },
        ],
      })),
      ...timingCharts("postgres", "256 indexed PostgreSQL reads/s", 95, (prefix) => [
        { id: `${prefix}.direct`, label: "Direct PostgreSQL" },
        { id: `${prefix}.tunnel`, label: "Native connector" },
      ]),
      {
        id: "postgres.failures",
        label: "256 indexed PostgreSQL reads/s · failed or missed queries",
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: [
          { id: "postgres.failures.direct", label: "Direct PostgreSQL" },
          { id: "postgres.failures.tunnel", label: "Native connector" },
        ],
      },
    ],
  },
  {
    id: "udp-prefer-direct",
    title: "connector · direct UDP",
    description:
      "Plain TCP and prefer-direct reach the same target. Offer 64 echoes/s, then transfer 8 MiB per connection per direction. Both peers must select direct UDP. Only probes may cross the relays, which have 20 ms added publisher–relay RTT.",
    charts: connectorCharts("udp-prefer-direct", "udp", "Direct UDP"),
  },
  {
    id: "udp-relay-only",
    title: "connector · relay only",
    description:
      "Direct delivery is disabled at both ends. Verify data through the relays in each direction for every workload. Same plain TCP control, 64 echoes/s and 8 MiB transfers, with no added delay.",
    charts: connectorCharts("udp-relay-only", "relay", "Through a relay"),
  },
  {
    id: "udp-adaptive",
    title: "connector · automatic path selection",
    description:
      "Both paths are available without added delay. Each peer chooses independently. Count observed changes between direct and relay delivery and the relayed share of inner QUIC bytes, including retransmissions, across measured echoes and streams.",
    charts: [
      {
        id: "udp-adaptive.switches",
        label: "Observed path changes",
        unit: "switches",
        better: "lower",
        aggregate: "sum",
        gate: false,
        series: ["connector", "publisher"].map((role) => ({
          id: `udp-adaptive.switches.${role}`,
          label: role,
        })),
      },
      {
        id: "udp-adaptive.relay_share",
        label: "Share of observed data bytes on relays",
        unit: "%",
        better: "lower",
        gate: false,
        series: [
          { id: "udp-adaptive.relay_share.sent", label: "Connector to publisher" },
          { id: "udp-adaptive.relay_share.received", label: "Publisher to connector" },
        ],
      },
      ...connectorCharts("udp-adaptive", "auto", "Auto"),
    ],
  },
  {
    id: "udp-auto",
    title: "connector · automatic selection with slower relays",
    description:
      "Only the publisher–relay leg has 20 ms added RTT. With the shorter direct path available, auto must keep all application traffic on direct UDP through the same echo and streaming workload.",
    charts: connectorCharts("udp-auto", "udp", "Auto over direct UDP"),
  },
  {
    id: "udp-interruption",
    title: "connector · UDP interruption",
    description:
      "Drop direct UDP in both directions, then restore it. All 16 connections must survive both changes. Show the worst time to a verified echo across repetitions, including coordination time.",
    charts: ["fallback", "recovery"].map((key): BenchmarkChart => ({
      id: `udp-interruption.${key}`,
      label:
        key === "fallback"
          ? "UDP loss to first relayed echo"
          : "UDP restoration to first direct echo",
      unit: "ms",
      better: "lower",
      aggregate: "max",
      series: ["auto", "prefer-direct"].map((mode) => ({ id: `udp-${mode}.${key}`, label: mode })),
    })),
  },
  {
    id: "continuity",
    title: "failure behavior",
    description:
      "Visitors keep opening new connections while one relay process is killed for 31 seconds, or one of two controls restarts. Existing streams on the killed relay may end. Next new-request response and restored redundancy are separate boundaries. Timings show the worst service and repetition; failures are totaled.",
    charts: (["relay", "control"] as const).flatMap((fault): BenchmarkChart[] => [
      {
        id: `${fault}.first`,
        label: `${fault} fault · next successful response per service`,
        unit: "ms",
        better: "lower",
        aggregate: "max",
        series: single(`${fault}.first`),
      },
      {
        id: `${fault}.repair`,
        label: `${fault} fault · restore ready connections`,
        unit: "ms",
        better: "lower",
        aggregate: "max",
        series: single(`${fault}.repair`),
      },
      {
        id: `${fault}.failures`,
        label: `${fault} fault · failed or missed requests`,
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: single(`${fault}.failures`),
      },
      {
        id: `${fault}.gap`,
        label: `${fault} fault · largest service response gap`,
        unit: "ms",
        better: "lower",
        aggregate: "max",
        series: single(`${fault}.gap`),
      },
      {
        id: `${fault}.streams`,
        label: `${fault} fault · interrupted held streams`,
        unit: "streams",
        better: "lower",
        gate: false,
        aggregate: "sum",
        series: single(`${fault}.streams`),
      },
    ]),
  },
  {
    id: "load",
    title: "tested load and cost",
    description:
      "A bounded load ladder, not maximum capacity: 32, 128, and 256 requests/s, with zero failures and a 250 ms p99 limit. Memory is measured per role's Linux container, including its runtime; target, visitors, and PostgreSQL are excluded.",
    charts: [
      {
        id: "load.rate",
        label: "verified offered load (ceiling: 256 requests/s)",
        unit: "requests/s",
        better: "higher",
        aggregate: "min",
        series: single("load.rate"),
      },
      {
        id: "load.cpu",
        label: "CPU at 256 requests/s · busiest process per role",
        unit: "%",
        better: "lower",
        gate: false,
        floor: 1,
        series: roles("load.cpu"),
      },
      {
        id: "load.memory",
        label: "peak sampled container memory at 256 requests/s · largest process per role",
        unit: "bytes",
        better: "lower",
        gate: false,
        series: roles("load.memory"),
      },
    ],
  },
  {
    id: "isolation",
    title: "competing traffic",
    description:
      "Interactive services share infrastructure with separate busy services carrying 32 Mbit/s in each direction and 32 progressing streams. This tests responsiveness under a declared workload, not unrestricted link speed.",
    charts: [
      ...timingCharts("mixed", "interactive requests, reused HTTPS connections"),
      {
        id: "mixed.failures",
        label: "failed or missed interactive requests",
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: [
          { id: "mixed.failures.direct", label: "Direct HTTPS" },
          ...single("mixed.failures"),
        ],
      },
      {
        id: "mixed.bandwidth",
        label: "verified application throughput",
        unit: "MiB/s",
        better: "higher",
        gate: false,
        series: [
          { id: "mixed.upload", label: "Upload" },
          { id: "mixed.download", label: "Download" },
        ],
      },
    ],
  },
  {
    id: "stability",
    title: "sustained traffic",
    description:
      "Ten minutes at 128 requests/s with 32 progressing streams, spanning normal renewal cycles. This is a bounded stability check, not an overnight soak or a proof that memory cannot grow later.",
    charts: [
      ...timingCharts("stability", "sustained requests", 95, (prefix) => paths(prefix).slice(1)),
      {
        id: "stability.failures",
        label: "failed or missed requests",
        unit: "requests",
        better: "lower",
        aggregate: "sum",
        series: single("stability.failures"),
      },
      {
        id: "stability.drift",
        label: "first-to-last-minute scheduled-to-completion p95 increase",
        unit: "ms",
        better: "lower",
        gate: false,
        aggregate: "max",
        series: paths("stability.drift").slice(1),
      },
      {
        id: "stability.memory",
        label: "first-to-last-minute mean memory growth · worst process per role",
        unit: "bytes",
        better: "lower",
        gate: false,
        aggregate: "max",
        series: roles("stability.memory"),
      },
      {
        id: "stability.files",
        label: "open-file growth · worst process per role",
        unit: "files",
        better: "lower",
        gate: false,
        aggregate: "max",
        series: roles("stability.files"),
      },
    ],
  },
  {
    id: "fleet",
    title: "keeping services alive",
    description:
      "Quiet ready services observed for a minute with normal DNS, certificate, lease, and publisher renewal cadences. Counts include control's observed SQL commands, not just isolated state-method calls.",
    charts: [
      {
        id: "fleet.sql",
        label: "quiet fleet · database work",
        unit: "SQL commands/s",
        better: "lower",
        gate: false,
        series: [
          { id: "fleet8.sql", label: "8 services" },
          { id: "fleet32.sql", label: "32 services" },
        ],
      },
    ],
  },
];

export const benchmarkMetrics = benchmarkGroups.flatMap((group) =>
  group.charts.flatMap((chart) =>
    chart.series.map((series) => ({
      ...series,
      unit: chart.unit,
      better: chart.better,
      gate: chart.gate ?? true,
      aggregate: chart.aggregate ?? "median",
      floor: chart.floor ?? 0,
    })),
  ),
);

export function benchmarkSummary(id: string, values: readonly number[]): number {
  const metric = benchmarkMetrics.find((metric) => metric.id === id);
  if (!metric) throw new Error(`unknown benchmark: ${id}`);
  if (values.length === 0 || values.some((value) => !Number.isFinite(value) || value < 0))
    throw new Error("benchmark samples must be finite nonnegative numbers");
  if (metric.aggregate === "sum") return values.reduce((sum, value) => sum + value, 0);
  if (metric.aggregate === "min") return Math.min(...values);
  if (metric.aggregate === "max") return Math.max(...values);
  const ordered = values.toSorted((a, b) => a - b);
  const middle = Math.floor(ordered.length / 2);
  const upper = ordered[middle];
  if (upper === undefined) throw new Error("benchmark samples are empty");
  if (ordered.length % 2) return upper;
  const lower = ordered[middle - 1];
  if (lower === undefined) throw new Error("benchmark samples have no middle pair");
  return (lower + upper) / 2;
}

export const benchmarkRuntimeImageSchema = z.string().regex(/^sha256:[a-f0-9]{64}$/);

export function inSuiteTwo(id: string): boolean {
  return !id.startsWith("udp-") && id !== "mixed.failures.direct";
}

// suite 3 adds connector profiles. the original 133 measurements keep their
// workloads and IDs; historical runs must still contain exactly that set.
const savedRun = z
  .strictObject({
    commit: z.string().regex(/^[a-f0-9]{40}$/),
    measured_at: z.iso.datetime(),
    suite_version: z.union([z.literal(2), z.literal(3)]),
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
      docker_kernel: z.string().min(1).max(200),
      runtime_image: benchmarkRuntimeImageSchema,
    }),
    metrics: z.record(z.string(), z.number().finite().nonnegative()),
    // retain every repetition, including lifecycle outliers. charts show these
    // bounds instead of presenting a median as the complete observation.
    observations: z.record(z.string(), z.array(z.number().finite().nonnegative()).min(3).max(15)),
  })
  .superRefine((run, context) => {
    const extra = new Set(Object.keys(run.metrics));
    for (const { id } of benchmarkMetrics) {
      if (run.suite_version === 2 && !inSuiteTwo(id)) continue;
      if (!extra.delete(id))
        context.addIssue({ code: "custom", message: `missing benchmark: ${id}` });
      const observations = run.observations[id];
      if (!observations || observations.length !== run.samples) {
        context.addIssue({ code: "custom", message: `incomplete repetitions: ${id}` });
      } else if (run.metrics[id] !== benchmarkSummary(id, observations)) {
        context.addIssue({ code: "custom", message: `summary does not match repetitions: ${id}` });
      }
    }
    for (const id of extra)
      context.addIssue({ code: "custom", message: `unknown benchmark: ${id}` });
    if (Object.keys(run.observations).some((id) => !(id in run.metrics))) {
      context.addIssue({ code: "custom", message: "unknown benchmark observations" });
    }
  });

export const benchmarkRunSchema = savedRun.safeExtend({ suite_version: z.literal(3) });
export const benchmarkHistorySchema = z.strictObject({
  schema_version: z.literal(2),
  runs: z.array(savedRun.safeExtend({ passed: z.boolean() })).max(200),
});
export type BenchmarkRun = z.infer<typeof benchmarkRunSchema>;
export type BenchmarkHistory = z.infer<typeof benchmarkHistorySchema>;
export const benchmarkHistoryURL =
  "https://raw.githubusercontent.com/madebyentropy/tnl/refs/heads/bench/results.json";
export function benchmarkSeries(run: z.infer<typeof savedRun>): string {
  return JSON.stringify([
    run.suite_version,
    run.samples,
    Object.entries(run.runner).toSorted(([a], [b]) => a.localeCompare(b)),
  ]);
}
