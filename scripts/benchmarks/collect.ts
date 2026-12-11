import { readFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { z } from "zod";
import type { ReferenceProfile } from "./profiles.ts";

const count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const request = z
  .object({
    publisher_transport: z.enum(["direct", "quic", "wss"]),
    url: z.url(),
    scheduled: z.iso.datetime(),
    started: z.iso.datetime(),
    first_body_byte: z.iso.datetime().optional(),
    duration: count,
    queue_delay: count,
    error: z.string().optional(),
    queue_expired: z.boolean().optional(),
  })
  .superRefine((row, context) => {
    if (!row.error && !row.queue_expired && row.queue_delay > row.duration)
      context.addIssue({ code: "custom", message: "request delay exceeds total duration" });
  });
const visitor = z.object({
  scheduled: count,
  completed: count,
  successes: count,
  failures: count,
  missed: count,
  queue_expired: count,
  Requests: z.array(request).nullish(),
  requests_file: z.string().optional(),
  HeldSurviving: count.optional(),
  HeldProgressing: count.optional(),
});
type Request = z.infer<typeof request>;
const resource = z.object({
  At: z.iso.datetime(),
  ProcessRunID: z.string(),
  CPUUsec: count,
  Memory: count,
  OpenFileDescriptors: count,
  CPUQuota: z.string(),
  MemoryLimit: z.string(),
  OOMKills: count,
  MemoryMaxEvents: count,
});
const snapshot = z.object({ Resources: z.record(z.string(), resource) });

async function json(directory: string, name: string): Promise<unknown> {
  return JSON.parse(await readFile(join(directory, `${name}.json`), "utf8"));
}
async function traffic(directory: string, phase: string, rate: number, seconds: number) {
  const visitors = z.array(visitor).parse(await json(directory, `${phase}-visitors`));
  const rows: Request[] = [];
  let offered = 0,
    failures = 0,
    completed = 0,
    streams = 0,
    progressing = 0;
  for (const result of visitors) {
    let requests = result.Requests ?? [];
    if (result.requests_file) {
      if (basename(result.requests_file) !== result.requests_file || requests.length !== 0)
        throw new Error("invalid reference request artifact");
      requests = (await readFile(join(directory, result.requests_file), "utf8"))
        .trim()
        .split("\n")
        .map((line) => request.parse(JSON.parse(line)));
    }
    if (
      result.completed !== result.successes + result.failures ||
      requests.length !== result.completed + result.queue_expired ||
      requests.filter((row) => row.queue_expired).length !== result.queue_expired ||
      requests.filter((row) => !row.error && !row.queue_expired).length !== result.successes
    ) {
      throw new Error("reference request samples do not match their counts");
    }
    rows.push(...requests);
    offered += result.scheduled;
    completed += result.successes;
    failures += result.failures + result.missed + result.queue_expired;
    streams += result.HeldSurviving ?? 0;
    progressing += result.HeldProgressing ?? 0;
  }
  if (offered !== rate * seconds || completed + failures !== offered)
    throw new Error(`reference offer mismatch: ${phase} ${offered}/${rate * seconds}`);
  return { rows, failures, offered, completed, streams, progressing };
}

export function percentile(values: readonly number[], percent: number): number {
  if (
    values.length === 0 ||
    values.some((value) => !Number.isFinite(value) || value < 0) ||
    !Number.isFinite(percent) ||
    percent <= 0 ||
    percent > 100
  )
    throw new Error("invalid latency samples");
  const value = values.toSorted((a, b) => a - b)[Math.ceil((values.length * percent) / 100) - 1];
  if (value === undefined) throw new Error("missing latency percentile");
  return value;
}

function latencies(
  rows: Request[],
  transport: string,
  percent: number,
  timing: "scheduled" | "request" | "queue" = "scheduled",
): number {
  const cohort = rows.filter((row) => row.publisher_transport === transport);
  if (cohort.length === 0 || (transport === "direct" && cohort.length !== rows.length))
    throw new Error(`incomplete reference transport cohort: ${transport}`);
  return percentile(
    cohort
      .filter((row) => !row.error && !row.queue_expired)
      .map(
        (row) =>
          (timing === "queue"
            ? row.queue_delay
            : timing === "request"
              ? row.duration - row.queue_delay
              : row.duration) / 1e6,
      ),
    percent,
  );
}

function collectTimings(
  metrics: Record<string, number>,
  prefix: string,
  rows: Request[],
  transports: string[],
  percent = 95,
) {
  for (const transport of transports) {
    for (const timing of ["scheduled", "request", "queue"] as const) {
      const part = timing === "scheduled" ? "" : `.${timing}`;
      metrics[`${prefix}${part}.p${percent}.${transport}`] = latencies(
        rows,
        transport,
        percent,
        timing,
      );
    }
  }
}

export async function collectProfile(
  profile: ReferenceProfile,
  directory: string,
): Promise<Record<string, number>> {
  const metrics: Record<string, number> = {};
  if (profile.profile === "postgres") {
    z.object({
      target_tls_classical_compatibility: z.literal(true),
      rows: z.literal(1000),
      row_bytes: z.literal(256),
    }).parse(await json(directory, "postgres-reference"));
    for (const [path, phase] of [
      ["direct", "direct-postgres-warm"],
      ["tunnel", "connect-postgres-warm"],
    ] as const) {
      const data = z
        .object({
          samples: count,
          scheduled: z.object({ p95_ms: z.number().nonnegative() }),
          request: z.object({ p95_ms: z.number().nonnegative() }),
          queue: z.object({ p95_ms: z.number().nonnegative() }),
        })
        .parse(await json(directory, `${phase}-latency`));
      const summary = z
        .object({
          scheduled: count,
          successes: count,
          failures: count,
          missed: count,
          queue_expired: count,
        })
        .parse(await json(directory, `${phase}-summary`));
      if (
        data.samples !== summary.successes ||
        summary.scheduled !== 256 * 30 ||
        summary.successes + summary.failures + summary.missed + summary.queue_expired !==
          summary.scheduled
      )
        throw new Error("incomplete PostgreSQL reference workload");
      metrics[`postgres.p95.${path}`] = data.scheduled.p95_ms;
      metrics[`postgres.request.p95.${path}`] = data.request.p95_ms;
      metrics[`postgres.queue.p95.${path}`] = data.queue.p95_ms;
      metrics[`postgres.failures.${path}`] =
        summary.failures + summary.missed + summary.queue_expired;
    }
    return metrics;
  }
  if (profile.profile === "fleet") {
    const data = z
      .object({ Duration: z.number().positive(), DatabaseExchanges: count })
      .parse(await json(directory, "quiet"));
    if (data.Duration < 60e9) throw new Error("quiet fleet did not span a full measurement minute");
    metrics[`${profile.id}.sql`] = data.DatabaseExchanges / (data.Duration / 1e9);
    return metrics;
  }
  const seconds = profile.profile === "stability" ? 600 : profile.profile === "fault" ? 100 : 30;
  const tunnel = await traffic(directory, "tunnel", profile.rate, seconds);
  if (profile.profile === "traffic" || profile.profile === "mixed") {
    const direct = await traffic(directory, "direct", profile.rate, 30);
    collectTimings(metrics, profile.id, direct.rows, ["direct"]);
    collectTimings(metrics, profile.id, tunnel.rows, ["quic", "wss"]);
    if (profile.id === "web128") {
      collectTimings(metrics, "web128", direct.rows, ["direct"], 99);
      collectTimings(metrics, "web128", tunnel.rows, ["quic", "wss"], 99);
      for (const path of ["direct", "tunnel"]) {
        const fresh = await traffic(directory, `${path}-new`, 128, 30);
        metrics[`web128.new.failures.${path}`] = fresh.failures;
        collectTimings(
          metrics,
          "web128.new",
          fresh.rows,
          path === "direct" ? ["direct"] : ["quic", "wss"],
        );
      }
    }
    if (profile.id === "web256") {
      await collectResources(directory, "tunnel", metrics);
    }
    if (profile.profile === "traffic") {
      metrics[`${profile.id}.failures.direct`] = direct.failures;
      metrics[`${profile.id}.failures.tunnel`] = tunnel.failures;
      if (["web32", "web128", "web256"].includes(profile.id)) {
        metrics["load.rate"] =
          direct.failures === 0 &&
          tunnel.failures === 0 &&
          latencies(direct.rows, "direct", 99) <= 250 &&
          ["quic", "wss"].every((transport) => latencies(tunnel.rows, transport, 99) <= 250)
            ? profile.rate
            : 0;
      }
    }
    if (profile.profile === "mixed") {
      if (tunnel.streams !== 32 || tunnel.progressing !== 32)
        throw new Error("mixed workload lost held streams");
      metrics["mixed.failures"] = tunnel.failures;
      for (const path of ["direct", "tunnel"]) {
        const bandwidth = z
          .object({
            target_bytes_per_second_per_direction: z.literal(4_000_000),
            target_duration: z.literal(30e9),
            streams_per_direction: z.literal(8),
            upload_bytes_per_second: z.number().positive(),
            download_bytes_per_second: z.number().positive(),
            upload_bytes: z.literal(120_000_000),
            expected_upload_bytes: z.literal(120_000_000),
            download_bytes: z.literal(120_000_000),
            expected_download_bytes: z.literal(120_000_000),
            failures: z.literal(0),
          })
          .parse(await json(directory, `${path}-bandwidth-summary`));
        if (path === "tunnel") {
          metrics["mixed.upload"] = bandwidth.upload_bytes_per_second / 2 ** 20;
          metrics["mixed.download"] = bandwidth.download_bytes_per_second / 2 ** 20;
        }
      }
    }
  } else if (profile.profile === "stability") {
    collectTimings(metrics, "stability", tunnel.rows, ["quic", "wss"]);
    const window = z
      .object({ Start: z.iso.datetime(), End: z.iso.datetime() })
      .parse(await json(directory, "tunnel-reference"));
    if (Date.parse(window.End) - Date.parse(window.Start) !== 600_000)
      throw new Error("invalid stability measurement window");
    for (const transport of ["quic", "wss"]) {
      const first = tunnel.rows.filter(
        (row) => Date.parse(row.scheduled) < Date.parse(window.Start) + 60_000,
      );
      const last = tunnel.rows.filter(
        (row) => Date.parse(row.scheduled) >= Date.parse(window.End) - 60_000,
      );
      metrics[`stability.drift.${transport}`] = Math.max(
        0,
        latencies(last, transport, 95) - latencies(first, transport, 95),
      );
    }
    metrics["stability.failures"] = tunnel.failures;
    if (tunnel.streams !== 32 || tunnel.progressing !== 32)
      throw new Error("stability workload lost held streams");
    await collectResources(directory, "tunnel", metrics, true);
  } else {
    const times = z
      .object({
        Start: z.iso.datetime(),
        End: z.iso.datetime(),
        Fault: z.object({
          Started: z.iso.datetime(),
          Exited: z.iso.datetime(),
          Restored: z.iso.datetime(),
        }),
        Repaired: z.iso.datetime(),
      })
      .parse(await json(directory, "tunnel-reference"));
    const fault = Date.parse(times.Fault.Exited);
    if (
      !(
        Date.parse(times.Start) < Date.parse(times.Fault.Started) &&
        Date.parse(times.Fault.Started) <= fault &&
        fault <= Date.parse(times.Fault.Restored) &&
        Date.parse(times.Fault.Restored) <= Date.parse(times.Repaired) &&
        Date.parse(times.Repaired) < Date.parse(times.End)
      ) ||
      tunnel.streams > 32
    ) {
      throw new Error("invalid reference fault boundaries");
    }
    const firsts: number[] = [],
      gaps: number[] = [];
    const urls = new Set(tunnel.rows.map((row) => row.url));
    if (urls.size !== profile.services) throw new Error("incomplete reference fault services");
    for (const url of urls) {
      const responses = tunnel.rows.flatMap((row) =>
        row.url === url && !row.error && !row.queue_expired && row.first_body_byte
          ? [{ started: Date.parse(row.started), first: Date.parse(row.first_body_byte) }]
          : [],
      );
      const first = responses
        .filter((row) => row.started >= fault)
        .map((row) => row.first)
        .toSorted((a, b) => a - b)[0];
      if (
        first === undefined ||
        responses.every((row) => row.first >= fault) ||
        responses.every((row) => row.first < Date.parse(times.Repaired))
      )
        throw new Error(
          "fault observations must include traffic before, during, and after repair for each service",
        );
      const boundaries = [
        Date.parse(times.Start),
        ...responses.map((row) => row.first),
        Date.parse(times.End),
      ].toSorted((a, b) => a - b);
      firsts.push(Math.max(0, first - fault));
      gaps.push(
        Math.max(
          ...boundaries.slice(1).map((value, index) => {
            const before = boundaries[index];
            if (before === undefined) throw new Error("missing response-gap boundary");
            return value - before;
          }),
        ),
      );
    }
    metrics[`${profile.id}.first`] = Math.max(...firsts);
    metrics[`${profile.id}.repair`] = Date.parse(times.Repaired) - Date.parse(times.Fault.Started);
    metrics[`${profile.id}.gap`] = Math.max(...gaps);
    metrics[`${profile.id}.failures`] = tunnel.failures;
    metrics[`${profile.id}.streams`] = 32 - tunnel.streams;
  }
  return metrics;
}

async function collectResources(
  directory: string,
  phase: string,
  metrics: Record<string, number>,
  growth = false,
) {
  const before = snapshot.parse(await json(directory, `${phase}-before`));
  const after = snapshot.parse(await json(directory, `${phase}-after`));
  const trends = z
    .record(
      z.string(),
      z.object({
        samples: count,
        maximum_memory: count,
        first_minute_mean_memory: count,
        last_minute_mean_memory: count,
        memory_max_events: count,
        oom_kills: count,
      }),
    )
    .parse(await json(directory, `${phase}-resource-trend`));
  for (const role of ["control", "ingress", "relay", "publisher"]) {
    const components = Object.keys(after.Resources).filter((name) => name.startsWith(role));
    if (components.length === 0) throw new Error(`missing measured role: ${role}`);
    const cpu: number[] = [],
      memory: number[] = [],
      files: number[] = [];
    for (const name of components) {
      const a = before.Resources[name],
        b = after.Resources[name];
      const trend = trends[name];
      if (
        !a ||
        !b ||
        a.ProcessRunID !== b.ProcessRunID ||
        b.CPUUsec < a.CPUUsec ||
        b.OOMKills !== a.OOMKills ||
        b.MemoryMaxEvents !== a.MemoryMaxEvents ||
        a.CPUQuota !== "100000 100000" ||
        b.CPUQuota !== a.CPUQuota ||
        a.MemoryLimit !== (role === "control" ? "1073741824" : "536870912") ||
        a.MemoryLimit !== b.MemoryLimit ||
        !trend ||
        trend.samples < (growth ? 30 : 5) ||
        trend.memory_max_events !== 0 ||
        trend.oom_kills !== 0
      )
        throw new Error(`invalid process resource interval: ${name}`);
      const seconds = (Date.parse(b.At) - Date.parse(a.At)) / 1000;
      if (seconds < (growth ? 600 : 30))
        throw new Error("resource observation window is too short");
      cpu.push((100 * (b.CPUUsec - a.CPUUsec)) / 1e6 / seconds);
      memory.push(
        growth
          ? Math.max(0, trend.last_minute_mean_memory - trend.first_minute_mean_memory)
          : trend.maximum_memory,
      );
      files.push(Math.max(0, b.OpenFileDescriptors - a.OpenFileDescriptors));
    }
    if (growth) {
      metrics[`stability.memory.${role}`] = Math.max(...memory);
      metrics[`stability.files.${role}`] = Math.max(...files);
    } else {
      metrics[`load.cpu.${role}`] = Math.max(...cpu);
      metrics[`load.memory.${role}`] = Math.max(...memory);
    }
  }
}
