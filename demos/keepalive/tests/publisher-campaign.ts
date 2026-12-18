import { setTimeout as delay } from "node:timers/promises";
import * as z from "zod/mini";
import { hostSchema } from "../src/peers/host.ts";
import type { Host } from "../src/peers/host.ts";
import { browserBuildExpectation } from "./browser-build.ts";

export function retirePublisherSlot(
  slot: { host?: Host; retiringRunID?: string; startupVerified: boolean },
  runID: string | undefined,
) {
  if (runID === undefined) return false;
  // retain a notice received before the page's publication snapshot is read.
  slot.retiringRunID = runID;
  if (slot.host?.runID !== runID) return false;
  delete slot.host;
  slot.startupVerified = false;
  return true;
}

const positive = () => z.number().check(z.positive());
const audienceCount = z.int().check(z.nonnegative());
export const publisherCampaignConfig = z.strictObject({
  browserBuild: browserBuildExpectation,
  publishers: z.int().check(z.positive()),
  audience: z.optional(audienceCount),
  readerRate: positive(),
  minutes: positive(),
  holdMinutes: positive(),
  startIntervalSeconds: z.optional(positive()),
  audienceRampSeconds: z.optional(positive()),
  controlTokenFile: z.string().check(z.minLength(1)),
  controlURL: z.url({ protocol: /^https$/ }).check(z.refine((url) => new URL(url).origin === url)),
  serviceID: z.string().check(z.regex(/^svc_[A-Za-z0-9]+$/)),
  integrationID: z.string().check(z.regex(/^int_[A-Za-z0-9]+$/)),
  environmentID: z.string().check(z.regex(/^dpl_[A-Za-z0-9]+$/)),
  teamID: z.string().check(z.regex(/^tm_[A-Za-z0-9]+$/)),
  seedProfile: z.string().check(z.minLength(1)),
  certificateFingerprint: z.string().check(z.regex(/^[a-f0-9]{64}$/)),
});

export function campaignLease(scope: { teamID: string; environmentID: string }, value: unknown) {
  return z
    .object({
      team_id: z.literal(scope.teamID),
      publisher_identity_id: hostSchema.shape.publisherID,
      display_id: z.string().check(z.regex(/^p-[a-z2-7]{12}$/)),
      assignments: z.tuple([z.object({ environment_id: z.literal(scope.environmentID) })]),
    })
    .parse(value);
}

export const publisherWorkerJob = z.strictObject({
  id: z.string(),
  region: z.string(),
  release: z.unknown(),
  readerRate: positive(),
  audience: audienceCount,
  audienceRampSeconds: positive(),
  startAt: z.number(),
  endsAt: z.number(),
  certificateFingerprint: z.string(),
});
export const publisherWorkerHosts = z.array(hostSchema);
export const publisherWorkerUpdate = z.object({
  hosts: publisherWorkerHosts,
  closed: z.array(z.string().check(z.regex(/^srun_[A-Za-z0-9]+$/))),
});
export const publisherWorkerRound = z.object({
  event: z.literal("verified"),
  round: z.int(),
  participants: z.int().check(z.nonnegative()),
  verified: publisherWorkerHosts,
});

const workerPlanMessages = {
  "keepalive.campaign_workers_invalid":
    "publisher workers must run in us-west-1 with a declared browser capacity",
  "keepalive.campaign_capacity_exceeded":
    "publisher allocation exceeds a worker's declared browser capacity",
  "keepalive.campaign_audience_invalid": "the campaign audience must be a nonnegative integer",
} as const;
type WorkerPlanCode = keyof typeof workerPlanMessages;

export class PublisherWorkerPlanError extends Error {
  readonly code: WorkerPlanCode;
  readonly classification = "invalid";
  readonly retryable = false;
  constructor(code: WorkerPlanCode, options?: ErrorOptions) {
    super(workerPlanMessages[code], options);
    this.name = "PublisherWorkerPlanError";
    this.code = code;
  }
}

export function publisherWorkerPlanFailure(cause: unknown) {
  const error =
    cause instanceof PublisherWorkerPlanError
      ? cause
      : new PublisherWorkerPlanError("keepalive.campaign_workers_invalid", { cause });
  return {
    code: error.code,
    classification: error.classification,
    retryable: error.retryable,
    message: error.message,
  };
}

const workerPlanInput = z.strictObject({
  publishers: z.int().check(z.positive()),
  workers: z
    .array(
      z.object({
        region: z.literal("us-west-1"),
        capacity: z.int().check(z.positive()),
      }),
    )
    .check(z.minLength(1)),
});

export function publisherWorkerPlan(
  publishers: number,
  workers: readonly { region: string; capacity?: number | undefined }[],
  audience?: number,
) {
  const parsedAudience = z.optional(audienceCount).safeParse(audience);
  if (!parsedAudience.success)
    throw new PublisherWorkerPlanError("keepalive.campaign_audience_invalid", {
      cause: parsedAudience.error,
    });
  let input: z.infer<typeof workerPlanInput>;
  try {
    input = workerPlanInput.parse({ publishers, workers });
  } catch (cause) {
    throw new PublisherWorkerPlanError("keepalive.campaign_workers_invalid", { cause });
  }
  const allocations = input.workers.map((worker, index) => {
    const slots =
      Math.floor(input.publishers / input.workers.length) +
      (index < input.publishers % input.workers.length ? 1 : 0);
    if (slots > worker.capacity)
      throw new PublisherWorkerPlanError("keepalive.campaign_capacity_exceeded");
    const workerAudience =
      parsedAudience.data === undefined
        ? slots * 50
        : Math.floor(parsedAudience.data / input.workers.length) +
          (index < parsedAudience.data % input.workers.length ? 1 : 0);
    return { slots, audience: workerAudience, readerShare: 1 / input.workers.length };
  });
  return { allocations };
}

export function publisherStartPacer(
  intervalMs: number,
  now = Date.now,
  sleep = (ms: number, signal: AbortSignal) => delay(ms, undefined, { signal }),
) {
  let nextAt = 0;
  let tail = Promise.resolve();
  return (signal: AbortSignal) => {
    const work = tail.then(async () => {
      signal.throwIfAborted();
      await sleep(Math.max(0, nextAt - now()), signal);
      signal.throwIfAborted();
      // a delayed start never creates a catch-up burst.
      nextAt = now() + intervalMs;
    });
    tail = work.catch(() => {});
    return work;
  };
}

export function publisherRoundRobin<T>(groups: readonly (readonly T[])[]): T[] {
  return Array.from({ length: Math.max(0, ...groups.map((group) => group.length)) }, (_, index) =>
    groups.flatMap((group) => {
      const item = group[index];
      return item === undefined ? [] : [item];
    }),
  ).flat();
}

export function publisherAudienceTarget(maximum: number, elapsedMs: number, rampSeconds: number) {
  return Math.min(maximum, Math.floor((maximum * Math.max(0, elapsedMs)) / (rampSeconds * 1_000)));
}

// requests own their deadlines, so the offered rate bounds in-flight work.
// there is no cumulative arrival budget or shared admission queue.
export async function publisherArrivals(
  rate: number,
  startAt: number,
  signal: AbortSignal,
  issue: (slot: number, due: number) => Promise<void>,
  skipped: (count: number) => void,
) {
  const stopped = new AbortController();
  const lifetime = AbortSignal.any([signal, stopped.signal]);
  const pending = new Set<Promise<void>>();
  const failures: unknown[] = [];
  let slot = 0;
  try {
    while (!lifetime.aborted) {
      const due = startAt + (slot * 1_000) / rate;
      await delay(Math.max(0, due - Date.now()), undefined, { signal: lifetime }).catch(
        (cause: unknown) => {
          if (!lifetime.aborted) throw cause;
        },
      );
      if (lifetime.aborted) break;
      const late = Math.floor(((Date.now() - due) * rate) / 1_000);
      if (late > 0) {
        skipped(late);
        slot += late;
      }
      const current = slot++;
      const work = issue(current, startAt + (current * 1_000) / rate)
        .catch((cause: unknown) => {
          failures.push(cause);
          stopped.abort();
        })
        .finally(() => pending.delete(work));
      pending.add(work);
    }
  } finally {
    await Promise.allSettled(pending);
  }
  if (failures.length) throw new AggregateError(failures, "publisher arrival owner failed");
}

// reserve synchronously, counting both live publishers and pending starts.
// each free worker refills immediately; one slow invitation cannot hold a batch.
// the owner releases reservations and joins browser cleanup inside start.
export async function recruitPublishers<T>({
  concurrency,
  signal,
  reserve,
  start,
  failed,
  sleep = (ms, lifetime) => delay(ms, undefined, { signal: lifetime }),
}: {
  concurrency: number;
  signal: AbortSignal;
  reserve: () => T | undefined;
  start: (reservation: T, signal: AbortSignal) => Promise<void>;
  failed: (cause: unknown, reservation: T) => void;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}) {
  if (!Number.isSafeInteger(concurrency) || concurrency < 1)
    throw new Error("invalid publisher recruitment concurrency");
  const stopped = new AbortController();
  const lifetime = AbortSignal.any([signal, stopped.signal]);
  const results = await Promise.allSettled(
    Array.from({ length: concurrency }, async () => {
      try {
        while (!lifetime.aborted) {
          const reservation = reserve();
          if (reservation !== undefined) {
            try {
              await start(reservation, lifetime);
              continue;
            } catch (cause) {
              if (!lifetime.aborted) failed(cause, reservation);
            }
          }
          await sleep(250, lifetime).catch((cause: unknown) => {
            if (!lifetime.aborted) throw cause;
          });
        }
      } catch (cause) {
        stopped.abort(cause);
        throw cause;
      }
    }),
  );
  const errors = results.flatMap((result) => (result.status === "rejected" ? [result.reason] : []));
  if (errors.length) throw new AggregateError(errors, "publisher recruitment owner failed");
}

// the independent demo includes its application HTML and scripts. run deletion
// and fleet replies have a smaller bound; both still use the aggregate budget.
export function publisherCleanupResponseLimit(url: URL, uptimeOrigin: string) {
  return url.origin === uptimeOrigin ? 256 * 1024 : 64 * 1024;
}
