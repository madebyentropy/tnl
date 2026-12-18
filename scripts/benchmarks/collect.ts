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
    bytes: count,
    tls: count,
    timeout: z.boolean().optional(),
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
  bytes: count,
  timeouts: count,
  workers: count.optional(),
  queue_slots: count.optional(),
  rate: count.positive(),
  offer_duration: count.positive(),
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
  const files = new Set<string>();
  let offered = 0,
    failures = 0,
    completed = 0,
    streams = 0,
    progressing = 0;
  for (const result of visitors) {
    if (result.rate * seconds !== result.scheduled || result.offer_duration !== seconds * 1e9)
      throw new Error(`reference offer mismatch: ${phase}`);
    let requests = result.Requests ?? [];
    if (result.requests_file) {
      if (
        basename(result.requests_file) !== result.requests_file ||
        requests.length !== 0 ||
        files.has(result.requests_file)
      )
        throw new Error("invalid reference request artifact");
      files.add(result.requests_file);
      requests = (await readFile(join(directory, result.requests_file), "utf8"))
        .trim()
        .split("\n")
        .map((line) => request.parse(JSON.parse(line)));
    }
    if (
      result.completed !== result.successes + result.failures ||
      requests.length !== result.completed + result.queue_expired ||
      requests.length + result.missed !== result.scheduled ||
      requests.filter((row) => row.timeout).length !== result.timeouts ||
      requests.filter((row) => row.queue_expired).length !== result.queue_expired ||
      requests.filter((row) => !row.error && !row.queue_expired).length !== result.successes
    ) {
      throw new Error("reference request samples do not match their counts");
    }
    // completions can arrive out of order. the scheduler uses a monotonic
    // clock; do not reconstruct its intervals from serialized wall times.
    const slots = new Set<string>();
    let verified = 0;
    for (const row of requests) {
      if (slots.has(row.scheduled)) throw new Error(`duplicate reference offer: ${phase}`);
      slots.add(row.scheduled);
      if (!row.error && !row.queue_expired) {
        if (!row.first_body_byte || row.timeout || row.duration > 5e9)
          throw new Error(`invalid successful reference request: ${phase}`);
        verified += row.bytes;
      }
    }
    if (verified !== result.bytes) throw new Error(`invalid verified byte count: ${phase}`);
    rows.push(...requests);
    offered += result.scheduled;
    completed += result.successes;
    failures += result.failures + result.missed + result.queue_expired;
    streams += result.HeldSurviving ?? 0;
    progressing += result.HeldProgressing ?? 0;
  }
  if (offered !== rate * seconds || completed + failures !== offered)
    throw new Error(`reference offer mismatch: ${phase} ${offered}/${rate * seconds}`);
  return { rows, failures, offered, completed, streams, progressing, visitors };
}

async function httpTraffic(
  directory: string,
  phase: string,
  profile: ReferenceProfile,
  seconds: number,
) {
  const data = await traffic(directory, phase, profile.rate, seconds);
  const direct = phase.startsWith("direct");
  const fresh = phase.endsWith("-new") || profile.profile === "fault";
  const urls = profile.services / (direct ? 2 : 1) / (profile.profile === "mixed" ? 2 : 1);
  const services = new Map<string, { transport: string; count: number }>();
  for (const row of data.rows) {
    const service = services.get(row.url) ?? { transport: row.publisher_transport, count: 0 };
    service.count++;
    if (
      direct !== (row.publisher_transport === "direct") ||
      service.transport !== row.publisher_transport ||
      service.count > data.offered / urls
    )
      throw new Error(`invalid reference transport cohort: ${phase}`);
    services.set(row.url, service);
    if (!row.error && !row.queue_expired && (row.bytes !== 32768 || (fresh && !row.tls)))
      throw new Error(`invalid HTTPS response evidence: ${phase}`);
  }
  for (const transport of direct ? ["direct"] : ["quic", "wss"]) {
    const cohort = [...services.values()].filter((service) => service.transport === transport);
    if (cohort.length !== urls / (direct ? 1 : 2))
      throw new Error(`incomplete reference transport cohort: ${transport}`);
  }
  return data;
}

async function requirePublisherImpairment(directory: string, profile: ReferenceProfile) {
  const loss = profile.id === "loss";
  const expected =
    "first" in profile
      ? ["publishers", "relay-a", "relay-b"]
      : ["publishers", "publishers-2", "publishers-3", "publishers-4", "relay-a", "relay-b"];
  const config = z
    .object({
      scenario: z.literal(loss ? "packet-loss" : "latency"),
      path: z.literal("publisher"),
      options: z.array(z.string()),
      endpoints: z.array(z.object({ service: z.string() })),
    })
    .parse(await json(directory, "network-impairment"));
  const options = loss ? ["loss", "random", "0.1%"] : ["delay", "10ms"];
  if (
    config.options.join(" ") !== [...options, "seed", "20261211"].join(" ") ||
    config.endpoints
      .map((endpoint) => endpoint.service)
      .sort()
      .join(" ") !== expected.join(" ")
  )
    throw new Error("wrong publisher–relay impairment");
  // active queues prove which links were impaired, not which carried user data.
  for (const name of expected) {
    const evidence = z
      .object({ qdisc: z.array(z.object({ kind: z.string(), packets: count })) })
      .parse(await json(directory, `${name}-netem`));
    if (!evidence.qdisc.some((queue) => queue.kind === "netem" && queue.packets > 0))
      throw new Error(`inactive publisher–relay impairment: ${name}`);
  }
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
  if ("scenario" in profile && ["latency", "packet-loss"].includes(profile.scenario))
    await requirePublisherImpairment(directory, profile);
  if ("first" in profile) return collectPeer(profile, directory);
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
  const tunnel = await httpTraffic(directory, "tunnel", profile, seconds);
  if (profile.profile === "traffic" || profile.profile === "mixed") {
    const direct = await httpTraffic(directory, "direct", profile, 30);
    collectTimings(metrics, profile.id, direct.rows, ["direct"]);
    collectTimings(metrics, profile.id, tunnel.rows, ["quic", "wss"]);
    if (profile.id === "web128") {
      collectTimings(metrics, "web128", direct.rows, ["direct"], 99);
      collectTimings(metrics, "web128", tunnel.rows, ["quic", "wss"], 99);
      for (const path of ["direct", "tunnel"]) {
        const fresh = await httpTraffic(directory, `${path}-new`, profile, 30);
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
      if (
        tunnel.streams !== 32 ||
        tunnel.progressing !== 32 ||
        direct.streams !== 32 ||
        direct.progressing !== 32
      )
        throw new Error("mixed workload lost held streams");
      metrics["mixed.failures"] = tunnel.failures;
      metrics["mixed.failures.direct"] = direct.failures;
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

async function collectDirectRecovery(
  directory: string,
  id: string,
  metrics: Record<string, number>,
) {
  if (id !== "ingress-direct")
    z.object({
      policy: z.literal(id.slice(4)),
      direct: z.literal(true),
      relay_sends: z.literal(0),
      relay_receives: z.literal(0),
      relay_probes: count.positive(),
      sessions: z.literal(2),
    }).parse(await json(directory, "udp-path"));
  z.object({
    dropped_in: count.positive(),
    dropped_out: count.positive(),
    fallback_sends: count.positive(),
    fallback_receives: count.positive(),
    recovery_sends: z.literal(0),
    recovery_receives: z.literal(0),
    ...(id === "ingress-direct" ? {} : { selections: z.literal(1), sessions: z.literal(2) }),
  }).parse(await json(directory, "udp-continuity"));
  const recovery = z
    .object({
      retained: z.literal(16),
      fallback: count.positive(),
      recovery: count.positive(),
    })
    .parse(await json(directory, "udp-recovery"));
  metrics[`${id}.fallback`] = recovery.fallback / 1e6;
  metrics[`${id}.recovery`] = recovery.recovery / 1e6;
}

async function collectLocalSelection(
  directory: string,
  id: string,
  metrics: Record<string, number>,
) {
  z.object({
    profile: z.literal(id),
    policy: z.literal("auto"),
    sessions: z.literal(2),
    selections: z.literal(1),
    invalid: z.literal(0),
    relay_probes: count.positive(),
  }).parse(await json(directory, "udp-path"));
  for (const role of ["connector", "publisher"]) {
    const { states, direct_attempts_succeeded } = z
      .object({
        states: z.array(z.enum(["relay", "checking", "direct"])),
        direct_attempts_succeeded: count,
      })
      .parse(await json(directory, `udp-${role}`));
    if (id !== "udp-adaptive") {
      if (states.length || direct_attempts_succeeded)
        throw new Error(`unexpected direct attempt by ${role}`);
    } else {
      const selected = states.filter((state) => state !== "checking");
      if (!direct_attempts_succeeded || !selected.length)
        throw new Error(`missing path selection evidence for ${role}`);
      metrics[`${id}.switches.${role}`] = selected.filter(
        (state, index) => index > 0 && state !== selected[index - 1],
      ).length;
    }
  }
}

type PeerProfile = Extract<ReferenceProfile, { first: string }>;
const packetCounts = z.object({
  Attempted: count,
  Submitted: count,
  Received: count,
  SendDropped: count,
  ReceiveDropped: count,
  ProbeSent: count,
  ProbeReceived: count,
});
const relaySlots = ["slot0", "slot1"] as const;
const packetFields = z.keyof(packetCounts).options;
const peerResource = resource.extend({
  ThrottledUsec: count,
  AllocatedBytes: count,
  Allocations: count,
  Packets: z.object({
    direct: packetCounts,
    udp: packetCounts,
    wss: packetCounts,
    slot0: packetCounts,
    slot1: packetCounts,
  }),
  Direct: z.boolean(),
  DirectAvailable: z.boolean(),
});

// both endpoints sample inside the same prepared/done barriers. only actual
// submissions and authenticated receives cover the verified byte lower bound.
// snapshots are sequential: a packet in flight can straddle a sample boundary.
async function peerInterval(
  profile: PeerProfile,
  directory: string,
  phase: string,
  upload: number,
  download: number,
  metrics: Record<string, number>,
) {
  const read = async (when: string) =>
    snapshotWithPackets.parse(await json(directory, `${phase}-${when}`)).Resources;
  const snapshotWithPackets = z.object({ Resources: z.record(z.string(), z.unknown()) });
  const [before, after] = await Promise.all([read("before"), read("after")]);
  const ingress = profile.profile === "ingress-peer";
  const first = ingress ? ["ingress-a", "ingress-b"] : ["connector"];
  const costs = {
    cpu_gib: 0,
    allocated_gib: 0,
    allocations_gib: 0,
    throttled: 0,
    send_dropped: 0,
    receive_dropped: 0,
  };
  function interval(name: string) {
    const a = peerResource.parse(before[name]),
      b = peerResource.parse(after[name]);
    if (
      !a.ProcessRunID ||
      a.ProcessRunID !== b.ProcessRunID ||
      Date.parse(a.At) >= Date.parse(b.At) ||
      a.CPUQuota !== "100000 100000" ||
      a.CPUQuota !== b.CPUQuota ||
      a.MemoryLimit !== "536870912" ||
      a.MemoryLimit !== b.MemoryLimit ||
      b.MemoryMaxEvents !== a.MemoryMaxEvents ||
      b.OOMKills !== a.OOMKills
    )
      throw new Error(`invalid peer resource interval: ${phase} ${name}`);
    for (const key of ["CPUUsec", "ThrottledUsec", "AllocatedBytes", "Allocations"] as const)
      if (b[key] < a[key]) throw new Error(`reset ${key} in ${phase} ${name}`);
    const gib = (upload + download) / 2 ** 30;
    if (gib) {
      costs.cpu_gib += (b.CPUUsec - a.CPUUsec) / 1e6 / gib;
      costs.allocated_gib += (b.AllocatedBytes - a.AllocatedBytes) / gib;
      costs.allocations_gib += (b.Allocations - a.Allocations) / gib;
    }
    costs.throttled += (b.ThrottledUsec - a.ThrottledUsec) / 1000;
    return { a, b };
  }
  function leg(names: string[], expected: PeerProfile["first"], tx: number, rx: number) {
    const slots = { slot0: { sent: 0, received: 0 }, slot1: { sent: 0, received: 0 } };
    let sent = 0,
      received = 0,
      relaySent = 0,
      relayReceived = 0,
      probesOut = 0,
      probesIn = 0,
      directProbesOut = 0,
      directProbesIn = 0;
    for (const name of names) {
      const { a, b } = interval(name);
      let active = false;
      for (const carrier of ["direct", "udp", "wss", ...relaySlots] as const) {
        const start = a.Packets[carrier],
          end = b.Packets[carrier];
        for (const key of packetFields) {
          if (end[key] < start[key])
            throw new Error(`reset ${carrier} counter in ${phase} ${name}`);
        }
        if (end.Submitted + end.SendDropped > end.Attempted)
          throw new Error(`impossible ${carrier} submissions in ${phase} ${name}`);
        const out = end.Submitted - start.Submitted,
          incoming = end.Received - start.Received;
        if (carrier === "slot0" || carrier === "slot1") {
          slots[carrier].sent += out;
          slots[carrier].received += incoming;
          continue;
        }
        const dropped = end.SendDropped - start.SendDropped,
          rejected = end.ReceiveDropped - start.ReceiveDropped;
        const attempted = end.Attempted - start.Attempted;
        if (out || incoming || attempted || dropped || rejected) {
          active = true;
          if (expected === "auto" ? carrier === "wss" : carrier !== expected)
            throw new Error(`unexpected ${carrier} data in ${phase} ${name}, expected ${expected}`);
        }
        costs.send_dropped += dropped;
        costs.receive_dropped += rejected;
        sent += out;
        received += incoming;
        if (carrier === "direct") {
          directProbesOut += end.ProbeSent - start.ProbeSent;
          directProbesIn += end.ProbeReceived - start.ProbeReceived;
        } else {
          relaySent += out;
          relayReceived += incoming;
          if (carrier === (expected === "wss" ? "wss" : "udp")) {
            probesOut += end.ProbeSent - start.ProbeSent;
            probesIn += end.ProbeReceived - start.ProbeReceived;
          }
        }
      }
      for (const p of [a.Packets, b.Packets]) {
        for (const key of packetFields) {
          if (p.slot0[key] + p.slot1[key] !== p.udp[key] + p.wss[key])
            throw new Error(`inconsistent relay ${key} in ${phase} ${name}`);
        }
      }
      if (
        active &&
        (expected === "auto"
          ? !a.DirectAvailable
          : expected === "direct"
            ? !a.Direct || !b.Direct
            : a.DirectAvailable || b.DirectAvailable)
      )
        throw new Error(`unexpected path selection in ${phase} ${name}`);
    }
    if (sent < Math.max(1, tx) || received < Math.max(1, rx))
      throw new Error(`incomplete ${expected} path evidence: ${phase} ${names.join("/")}`);
    if (phase.startsWith("echo-") && (!probesOut || !probesIn))
      throw new Error(`missing bidirectional relay probes: ${phase} ${names.join("/")}`);
    if (
      phase.startsWith("echo-") &&
      (expected === "auto" || expected === "direct") &&
      (!directProbesOut || !directProbesIn)
    )
      throw new Error(`missing bidirectional direct probes: ${phase} ${names.join("/")}`);
    return { sent, received, relaySent, relayReceived, slots };
  }
  const observed = leg(first, profile.first, upload, download);
  const publisher = leg(["publishers"], profile.last, download, upload);
  // a relay can change carrier between its two legs, but never the signed
  // slot. match each direction on that slot before adding up the coverage.
  const wire =
    ingress || profile.path === "udp"
      ? undefined
      : z
          .object({
            relay_sent: count,
            relay_received: count,
            direct_sent: count,
            direct_received: count,
          })
          .parse(await json(directory, `${phase}-delivery`));
  if (profile.path === "relay" && wire && (wire.direct_sent || wire.direct_received))
    throw new Error(`direct data in relay-only measurement: ${phase}`);
  function covered(
    sent: typeof observed,
    read: typeof observed,
    relay = Infinity,
    direct = Infinity,
  ) {
    let relayed = 0;
    for (const slot of relaySlots)
      relayed += Math.min(sent.slots[slot].sent, read.slots[slot].received);
    return (
      Math.min(relayed, relay) +
      Math.min(sent.sent - sent.relaySent, read.received - read.relayReceived, direct)
    );
  }
  if (
    covered(observed, publisher, wire?.relay_sent, wire?.direct_sent) < Math.max(1, upload) ||
    covered(publisher, observed, wire?.relay_received, wire?.direct_received) <
      Math.max(1, download)
  )
    throw new Error(`incomplete connector path evidence: ${phase}`);
  if (phase === "stream-b-16-udp") {
    for (const name of ["relay-a", "relay-b"]) interval(name);
    for (const [key, value] of Object.entries(costs)) metrics[`${profile.id}.${key}`] = value;
  }
  return observed;
}

async function collectPeer(profile: PeerProfile, directory: string) {
  const metrics: Record<string, number> = {};
  const { id, rate, path: carrier } = profile;
  z.object({ open_runs: z.literal(0), live_native_owners: z.literal(0) }).parse(
    await json(directory, "connect-cleanup"),
  );
  if (carrier === "udp") await collectDirectRecovery(directory, id, metrics);
  else if (profile.profile === "connector-udp") await collectLocalSelection(directory, id, metrics);

  let relaySent = 0,
    relayReceived = 0,
    sent = 0,
    received = 0;
  async function delivery(phase: string, upload: number, download: number) {
    const observed = await peerInterval(profile, directory, phase, upload, download, metrics);
    sent += observed.sent;
    received += observed.received;
    relaySent += observed.relaySent;
    relayReceived += observed.relayReceived;
  }
  for (const path of ["tcp", carrier]) {
    const transport = path === "tcp" ? "direct" : profile.last === "wss" ? "wss" : "quic";
    const suffix = path === "tcp" ? "tcp" : "udp";
    for (const workers of [1, 16]) {
      for (const size of [256, 65536]) {
        const phase = `echo-${size}-${workers}-${suffix}`;
        const data = await traffic(directory, phase, rate, 30);
        const [result] = data.visitors;
        if (
          data.visitors.length !== 1 ||
          !result ||
          result.rate !== rate ||
          result.offer_duration !== 30e9 ||
          result.workers !== workers ||
          result.queue_slots !== 16 ||
          result.bytes !== data.completed * (size + 4) ||
          data.rows.some(
            (row) =>
              row.publisher_transport !== transport ||
              (!row.error && !row.queue_expired && row.bytes !== size + 4),
          )
        )
          throw new Error(`invalid connector echo measurement: ${phase}`);
        const prefix = `${id}.echo.${size}.${workers}`;
        if (path !== "tcp") await delivery(phase, result.bytes, result.bytes);
        metrics[`${prefix}.failures.${path}`] = data.failures;
        metrics[`${prefix}.p95.${path}`] = latencies(data.rows, transport, 95);
        metrics[`${prefix}.request.p95.${path}`] = latencies(data.rows, transport, 95, "request");
        metrics[`${prefix}.queue.p95.${path}`] = latencies(data.rows, transport, 95, "queue");
        if (path !== "tcp" && size === 65536 && workers === 16)
          await collectResources(directory, phase, metrics, false, id);
      }
      for (const direction of ["u", "d", "b"]) {
        const phase = `stream-${direction}-${workers}-${suffix}`;
        const oneWay = workers * 8 * 2 ** 20;
        const bytes = oneWay * (direction === "b" ? 2 : 1);
        const stream = z
          .object({
            direction: z.literal(direction),
            workers: z.literal(workers),
            bytes: z.literal(bytes),
            elapsed: count.positive(),
          })
          .parse(await json(directory, phase));
        if (path !== "tcp")
          await delivery(phase, direction === "d" ? 0 : oneWay, direction === "u" ? 0 : oneWay);
        metrics[`${id}.stream.${direction}.${workers}.${path}`] =
          bytes / 2 ** 20 / (stream.elapsed / 1e9);
      }
    }
  }
  if (carrier === "auto") {
    metrics[`${id}.relay_share.sent`] = (100 * relaySent) / sent;
    metrics[`${id}.relay_share.received`] = (100 * relayReceived) / received;
  }
  return metrics;
}

async function collectResources(
  directory: string,
  phase: string,
  metrics: Record<string, number>,
  growth = false,
  prefix = "load",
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
  const roles =
    prefix === "load"
      ? ["control", "ingress", "relay", "publisher"]
      : [prefix.startsWith("ingress-") ? "ingress" : "connector", "publisher"];
  for (const role of roles) {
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
      metrics[`${prefix}.cpu.${role}`] = Math.max(...cpu);
      metrics[`${prefix}.memory.${role}`] = Math.max(...memory);
    }
  }
}
