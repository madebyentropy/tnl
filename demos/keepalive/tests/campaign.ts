import * as z from "zod/mini";
import { fleet } from "../src/fleet.ts";
import type { Release } from "../src/release.ts";

const positive = (max: number) => z.int().check(z.minimum(1), z.maximum(max));
export const campaignSchema = z.strictObject({
  schema: z.literal(1),
  site: z.literal(`https://${fleet.site}`),
  release: z.string().check(z.regex(/^[a-f0-9]{64}$/)),
  serverDigest: z.string().check(z.regex(/^sha256:[a-f0-9]{64}$/)),
  maxArrivals: positive(100_000),
  maxDecodedBytes: positive(4 * 1024 ** 3),
  concurrencyPerReader: positive(128),
  connections: z.enum(["fresh", "reuse"]),
  stages: z
    .array(
      z.strictObject({
        rate: z.number().check(z.minimum(0), z.maximum(100)),
        seconds: positive(3_600),
      }),
    )
    .check(z.minLength(1), z.maxLength(12)),
  readers: z
    .array(
      z.strictObject({
        id: z.string().check(z.regex(/^i-[a-f0-9]{17}$/)),
        region: z.enum(["us-east-1", "us-west-1"]),
        weight: positive(99),
      }),
    )
    .check(z.minLength(2), z.maxLength(4)),
});
export type Campaign = z.infer<typeof campaignSchema>;
export const loadWorkerSchema = z.object({
  id: z.string().check(z.regex(/^i-[a-f0-9]{17}$/)),
  region: z.string().check(z.regex(/^[a-z]{2}(?:-[a-z]+)+-\d$/)),
  role: z.enum(["reader", "browser"]),
  ssh: z.strictObject({
    host: z.ipv4(),
    key: z.string().check(z.minLength(1)),
    knownHosts: z.string().check(z.minLength(1)),
  }),
  endpoint: z.optional(z.url({ protocol: /^ws$/ })),
  capacity: z.optional(z.int().check(z.positive())),
});
export type LoadWorker = z.infer<typeof loadWorkerSchema>;

const infrastructureSchema = z.object({
  schema: z.literal(1),
  event: z.literal("infrastructure"),
  at: z.number(),
  complete: z.literal(true),
  regions: z.array(
    z.object({
      region: z.string(),
      services: z.array(
        z.object({
          role: z.string(),
          tasks: z.array(z.object({ digest: z.nullable(z.string()), status: z.string() })),
        }),
      ),
      metrics: z.array(
        z.object({ name: z.string(), at: z.nullable(z.string()), value: z.nullable(z.number()) }),
      ),
    }),
  ),
});

export function campaignInfrastructure(value: unknown, digest: string, now = Date.now()) {
  const sample = infrastructureSchema.parse(value);
  if (
    !Number.isFinite(sample.at) ||
    sample.at > now + 5_000 ||
    sample.at < now - 60_000 ||
    sample.regions.length !== 2
  )
    throw new Error("campaign infrastructure observation is stale");
  for (const region of ["us-east-1", "us-west-1"]) {
    const matches = sample.regions.filter((reading) => reading.region === region);
    const reading = matches[0];
    if (matches.length !== 1 || !reading)
      throw new Error("campaign infrastructure region is missing");
    for (const role of [
      "ingress",
      "relay-a",
      "relay-b",
      ...(region === "us-east-1" ? ["control"] : []),
    ]) {
      const services = reading.services.filter((service) => service.role === role);
      const service = services[0];
      if (
        services.length !== 1 ||
        !service ||
        !service.tasks.length ||
        service.tasks.some((task) => task.digest !== digest)
      )
        throw new Error("campaign server digest or pool coverage changed");
      for (const name of ["CPUUtilization", "MemoryUtilization"]) {
        const metrics = reading.metrics.filter((metric) => metric.name === `${role}.${name}`);
        const metric = metrics[0];
        const time = metric?.at ? Date.parse(metric.at) : NaN;
        if (
          metrics.length !== 1 ||
          metric?.value == null ||
          !Number.isFinite(metric.value) ||
          !Number.isFinite(time) ||
          time < now - 6 * 60_000 ||
          time > now + 5_000
        )
          throw new Error("campaign resource metrics are missing or stale");
      }
    }
  }
  return sample;
}

export function campaignPlan(value: unknown, release: Release) {
  const config = campaignSchema.parse(value);
  const seconds = config.stages.reduce((sum, s) => sum + s.seconds, 0);
  const arrivals = config.stages.reduce((sum, s) => sum + Math.ceil(s.rate * s.seconds), 0);
  const assets = ["/index.html", "/app.js"].map((name) => {
    const asset = release.assets.find((a) => a.path === name);
    if (!asset) throw new Error("campaign release must pin HTML and JavaScript");
    return asset;
  });
  if (
    config.release !== release.id ||
    seconds > 9_000 ||
    arrivals === 0 ||
    arrivals > config.maxArrivals ||
    arrivals * assets.reduce((sum, a) => sum + a.size, 0) > config.maxDecodedBytes ||
    new Set(config.readers.map((r) => r.id)).size !== config.readers.length ||
    new Set(config.readers.map((r) => r.region)).size !== 2 ||
    config.readers.reduce((sum, r) => sum + r.weight, 0) > 100
  )
    throw new Error("campaign exceeds its pinned workload bounds");
  const weights = config.readers.map((r) => r.weight);
  const modulus = weights.reduce((sum, weight) => sum + weight, 0);
  const assigned = weights.map((weight) => ({ weight, residues: [] as number[] }));
  for (let slot = 0; slot < modulus; slot++) {
    const next = assigned.reduce((a, b) =>
      ((slot + 1) * b.weight) / modulus - b.residues.length >
      ((slot + 1) * a.weight) / modulus - a.residues.length
        ? b
        : a,
    );
    next.residues.push(slot);
  }
  return {
    config,
    seconds,
    arrivals,
    assets,
    shards: assigned.map(({ residues }) => ({ residues, modulus })),
  };
}

export function readerSSH(worker: LoadWorker) {
  return [
    "-i",
    worker.ssh.key,
    "-o",
    "IdentitiesOnly=yes",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=15",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ServerAliveInterval=10",
    "-o",
    "ServerAliveCountMax=2",
    "-o",
    `UserKnownHostsFile="${worker.ssh.knownHosts.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`,
    "-o",
    `HostKeyAlias=${worker.id}`,
    `ubuntu@${worker.ssh.host}`,
  ];
}
