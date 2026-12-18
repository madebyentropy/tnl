import { z } from "zod";

export type BenchmarkMetric = { id: string; label: string };
export type BenchmarkChart = {
  id: string;
  label: string;
  unit:
    | "ms"
    | "MiB/s"
    | "CPU s/GiB"
    | "bytes/GiB"
    | "allocations/GiB"
    | "bytes"
    | "%"
    | "requests"
    | "requests/s"
    | "SQL commands/s"
    | "files"
    | "switches"
    | "streams";
  better: "lower" | "higher";
  aggregate?: "median" | "min" | "max" | "sum";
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
    { part: ".request", label: "request start to completion" },
    { part: "", label: "scheduled start to completion" },
    { part: ".queue", label: "wait before request start" },
  ].map((timing) => ({
    id: `${prefix}${timing.part}.p${percent}`,
    label: `${label} · ${timing.label} · p${percent}`,
    unit: "ms",
    better: "lower",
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
      series: [id.startsWith("ingress-") ? "ingress" : "connector", "publisher"].map((role) => ({
        id: `${id}.${key}.${role}`,
        label: role,
      })),
    });
  }
  return charts;
}

// keep the original charts as the exact suite 3 and 4 metric inventory.
const suiteFourGroups: readonly {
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
        series: roles("load.cpu"),
      },
      {
        id: "load.memory",
        label: "peak sampled container memory at 256 requests/s · largest process per role",
        unit: "bytes",
        better: "lower",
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
        aggregate: "max",
        series: paths("stability.drift").slice(1),
      },
      {
        id: "stability.memory",
        label: "first-to-last-minute mean memory growth · worst process per role",
        unit: "bytes",
        better: "lower",
        aggregate: "max",
        series: roles("stability.memory"),
      },
      {
        id: "stability.files",
        label: "open-file growth · worst process per role",
        unit: "files",
        better: "lower",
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
        series: [
          { id: "fleet8.sql", label: "8 services" },
          { id: "fleet32.sql", label: "32 services" },
        ],
      },
    ],
  },
];

// a path name describes both legs, in order from the first endpoint to the
// publisher. the metric suffixes for the four existing profiles are stable.
export const peerCases = [
  { id: "udp-auto", path: "udp", first: "direct", last: "direct" },
  { id: "udp-prefer-direct", path: "udp", first: "direct", last: "direct" },
  { id: "udp-relay-only", path: "relay", first: "udp", last: "udp" },
  { id: "udp-adaptive", path: "auto", first: "auto", last: "auto" },
  { id: "udp-udp-wss", path: "relay", first: "udp", last: "wss" },
  { id: "udp-wss-udp", path: "relay", first: "wss", last: "udp" },
  { id: "udp-wss-wss", path: "relay", first: "wss", last: "wss" },
  { id: "ingress-direct", path: "udp", first: "direct", last: "direct" },
  { id: "ingress-udp-udp", path: "relay", first: "udp", last: "udp" },
  { id: "ingress-udp-wss", path: "relay", first: "udp", last: "wss" },
  { id: "ingress-wss-udp", path: "relay", first: "wss", last: "udp" },
  { id: "ingress-wss-wss", path: "relay", first: "wss", last: "wss" },
  { id: "ingress-adaptive", path: "auto", first: "auto", last: "auto" },
] as const;

function peerCosts(id: string): BenchmarkChart[] {
  return (
    [
      ["cpu_gib", "CPU time", "CPU s/GiB"],
      ["allocated_gib", "Go heap allocation", "bytes/GiB"],
      ["allocations_gib", "Go heap objects", "allocations/GiB"],
      ["throttled", "CPU throttling", "ms"],
      ["send_dropped", "Locally dropped before submission", "bytes"],
      ["receive_dropped", "Locally dropped at reception", "bytes"],
    ] as const
  ).map(([key, label, unit]) => ({
    id: `${id}.${key}`,
    label: `16 connections, duplex · ${label}`,
    unit,
    better: "lower",
    series: single(
      `${id}.${key}`,
      key.endsWith("_dropped") ? "Both endpoints" : "Both endpoints and relays",
    ),
  }));
}

export const benchmarkGroups: typeof suiteFourGroups = [
  ...suiteFourGroups.map((group) =>
    peerCases.some((p) => p.id === group.id)
      ? { ...group, charts: [...group.charts, ...peerCosts(group.id)] }
      : group,
  ),
  ...peerCases
    .filter((p) => !suiteFourGroups.some((group) => group.id === p.id))
    .map(({ id, path, first, last }) => {
      const role = id.startsWith("ingress-") ? "ingress" : "connector";
      const label =
        path === "udp"
          ? "Direct UDP"
          : path === "auto"
            ? "Automatic selection"
            : `${first.toUpperCase()} / ${last.toUpperCase()}`;
      const charts = connectorCharts(id, path, label);
      if (path === "udp") {
        for (const key of ["fallback", "recovery"])
          charts.push({
            id: `${id}.${key}`,
            label: `16 retained connections · ${key}`,
            unit: "ms",
            better: "lower",
            aggregate: "max",
            series: single(`${id}.${key}`),
          });
      }
      if (path === "auto")
        charts.push({
          id: `${id}.relay_share`,
          label: "Share of observed data bytes on relays",
          unit: "%",
          better: "lower",
          series: [
            { id: `${id}.relay_share.sent`, label: "Ingress to publisher" },
            { id: `${id}.relay_share.received`, label: "Publisher to ingress" },
          ],
        });
      return {
        id,
        title: `${role} · ${label}`,
        description:
          path === "relay"
            ? `Direct delivery disabled. Verify ${first.toUpperCase()} between ${role} and relay and ${last.toUpperCase()} between relay and publisher, in both directions.`
            : path === "auto"
              ? "Direct UDP and protected relay UDP available without added delay. Each direction chooses independently."
              : "Prefer direct UDP with 20 ms added publisher–relay RTT. Retain 16 visitor and target connections across direct loss and recovery.",
        charts: [...charts, ...peerCosts(id)],
      };
    }),
];

function chartMetrics(groups: typeof benchmarkGroups) {
  return groups.flatMap((group) =>
    group.charts.flatMap((chart) =>
      chart.series.map((series) => ({
        ...series,
        unit: chart.unit,
        better: chart.better,
        aggregate: chart.aggregate ?? "median",
      })),
    ),
  );
}
export const benchmarkMetrics = chartMetrics(benchmarkGroups);
export const historicalMetrics = chartMetrics(suiteFourGroups);

// the runner and the history reader must agree on exactly which workloads ran.
export const benchmarkProfiles = {
  quick: ["web32", "udp-auto", "ingress-udp-udp"],
  nightly: ["web32", "web256", "postgres", "udp-auto", "udp-relay-only", "ingress-udp-udp"],
} as const;

export const suiteFourPrimaryIds: ReadonlySet<string> = new Set([
  "web32.request.p95.quic",
  "web32.request.p95.wss",
  "web256.request.p95.quic",
  "web256.request.p95.wss",
  "postgres.request.p95.tunnel",
  ...[1, 16].flatMap((workers) => [
    `udp-auto.echo.256.${workers}.request.p95.udp`,
    `udp-auto.echo.65536.${workers}.request.p95.udp`,
    `udp-auto.stream.u.${workers}.udp`,
    `udp-auto.stream.d.${workers}.udp`,
    `udp-auto.stream.b.${workers}.udp`,
  ]),
  "udp-auto.fallback",
  "udp-auto.recovery",
]);
export const primaryBenchmarkIds: ReadonlySet<string> = new Set([
  ...suiteFourPrimaryIds,
  ...["udp-relay-only", "ingress-udp-udp"].flatMap((id) =>
    [1, 16].flatMap((workers) => [
      `${id}.echo.256.${workers}.request.p95.relay`,
      `${id}.echo.65536.${workers}.request.p95.relay`,
      ...["u", "d", "b"].map((direction) => `${id}.stream.${direction}.${workers}.relay`),
    ]),
  ),
]);

export function profileMetrics(profiles: readonly string[], metrics = benchmarkMetrics) {
  return metrics.filter(({ id }) =>
    // web256 collects per-role costs. load.rate requires the entire ladder.
    id.startsWith("load.")
      ? id !== "load.rate" && profiles.includes("web256")
      : profiles.some((profile) => id.startsWith(`${profile}.`)),
  );
}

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

const measurement = z.strictObject({
  commit: z.string().regex(/^[a-f0-9]{40}$/),
  measured_at: z.iso.datetime(),
  samples: z.number().int().min(1).max(15),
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
  observations: z.record(z.string(), z.array(z.number().finite().nonnegative()).min(1).max(15)),
});

function complete(metrics: readonly BenchmarkMetric[]) {
  return (run: z.infer<typeof measurement>, context: z.RefinementCtx) => {
    const extra = new Set(Object.keys(run.metrics));
    for (const { id } of metrics) {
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
    if (Object.keys(run.observations).some((id) => !Object.hasOwn(run.metrics, id))) {
      context.addIssue({ code: "custom", message: "unknown benchmark observations" });
    }
  };
}

// one-pass results have their own shape and are never eligible for publication.
export function diagnosticSchema(profile?: string) {
  const profiles = profile === undefined ? benchmarkProfiles.quick : [profile];
  const metrics = profileMetrics(profiles);
  if (!metrics.length) throw new Error("unknown diagnostic profile");
  return measurement
    .extend({
      suite_version: z.literal(5),
      tier: z.literal(profile === undefined ? "quick" : "profile"),
      profiles: z
        .array(z.string())
        .refine(
          (ids) =>
            ids.length === profiles.length && profiles.every((id, index) => id === ids[index]),
        ),
      samples: z.literal(1),
    })
    .superRefine(complete(metrics));
}

const nightly = complete(profileMetrics(benchmarkProfiles.nightly));
const full = complete(benchmarkMetrics);
export const benchmarkRunSchema = measurement
  .extend({
    suite_version: z.literal(5),
    tier: z.enum(["nightly", "full"]),
    samples: z.literal(3),
  })
  .superRefine((run, context) => (run.tier === "nightly" ? nightly : full)(run, context));

// suite 3 added the connector profiles and the mixed direct failure count.
// both older suites remain readable, with their original exact metric sets.
export function inSuiteTwo(id: string): boolean {
  return (
    historicalMetrics.some((metric) => metric.id === id) &&
    !id.startsWith("udp-") &&
    id !== "mixed.failures.direct"
  );
}
const suiteTwo = complete(historicalMetrics.filter(({ id }) => inSuiteTwo(id)));
const historicalFull = complete(historicalMetrics);
const historicalNightly = complete(
  profileMetrics(["web32", "web256", "postgres", "udp-auto"], historicalMetrics),
);
const suiteFour = measurement
  .extend({
    suite_version: z.literal(4),
    tier: z.enum(["nightly", "full"]),
    samples: z.literal(3),
    passed: z.boolean(),
  })
  .superRefine((run, context) =>
    (run.tier === "nightly" ? historicalNightly : historicalFull)(run, context),
  );
const legacyRun = measurement
  .extend({
    suite_version: z.union([z.literal(2), z.literal(3)]),
    samples: z.number().int().min(3).max(15),
    passed: z.boolean(),
  })
  .superRefine((run, context) =>
    (run.suite_version === 2 ? suiteTwo : historicalFull)(run, context),
  );
export const benchmarkHistorySchema = z.strictObject({
  schema_version: z.literal(2),
  runs: z
    .array(
      z.discriminatedUnion("suite_version", [
        legacyRun,
        suiteFour,
        benchmarkRunSchema.safeExtend({ passed: z.boolean() }),
      ]),
    )
    .max(200),
});
export type BenchmarkRun = z.infer<typeof benchmarkRunSchema>;
export type BenchmarkHistory = z.infer<typeof benchmarkHistorySchema>;
export const benchmarkHistoryFiles = { nightly: "results.json", full: "full.json" } as const;
const historyRoot = "https://raw.githubusercontent.com/madebyentropy/tnl/refs/heads/bench/";
export const benchmarkHistoryURL = historyRoot + benchmarkHistoryFiles.nightly;
export const fullBenchmarkHistoryURL = historyRoot + benchmarkHistoryFiles.full;
export function benchmarkSeries(run: BenchmarkRun | BenchmarkHistory["runs"][number]): string {
  return JSON.stringify([
    run.suite_version,
    ...("tier" in run ? [run.tier] : []),
    run.samples,
    Object.entries(run.runner).toSorted(([a], [b]) => a.localeCompare(b)),
  ]);
}
