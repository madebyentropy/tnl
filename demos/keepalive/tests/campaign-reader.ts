import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { campaignPlan } from "./campaign.ts";
import { parseRelease, readBytes } from "../src/release.ts";
import { readerConnections, readerOpen } from "./reader-load.ts";
import { runArrivals } from "./arrivals.ts";
import { periodic } from "./measure.ts";
import { PATH_CHECK, PATH_BYTES, parsePathResult } from "../src/path.ts";

// stdin is both the start barrier and the owner heartbeat. losing the SSH
// controller aborts arrivals and joins requests before the final end record.
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
const startupTimer = setTimeout(() => input.close(), 30_000);
const lifetime = new AbortController();
input.once("close", () => lifetime.abort());
process.once("SIGTERM", () => lifetime.abort());
process.once("SIGINT", () => lifetime.abort());
const messages = input[Symbol.asyncIterator]();
const first = await messages.next();
if (first.done || first.value.length > 128 * 1024) throw new Error("missing bounded reader job");
const job: unknown = JSON.parse(first.value);
if (
  !job ||
  typeof job !== "object" ||
  !("config" in job) ||
  !("release" in job) ||
  !("reader" in job) ||
  typeof job.reader !== "string"
)
  throw new Error("invalid reader job");
const release = await parseRelease(job.release);
const plan = campaignPlan(job.config, release);
const index = plan.config.readers.findIndex((reader) => reader.id === job.reader);
if (index < 0) throw new Error("reader is not assigned to this campaign");
const reader = plan.config.readers[index];
const shard = plan.shards[index];
if (!reader || !shard) throw new Error("reader assignment is missing");
const emit = (event: string, fields: Record<string, unknown> = {}) => {
  if (
    !process.stdout.write(
      JSON.stringify({
        event,
        reader: reader.id,
        region: reader.region,
        at: Date.now(),
        ...fields,
      }) + "\n",
    )
  ) {
    // a stalled report must not turn into an unbounded generator-side queue.
    lifetime.abort(new Error("reader report backpressure"));
  }
};
let stage = -1;
async function pathSample(parent: AbortSignal) {
  const challenge = crypto.randomUUID();
  const signal = AbortSignal.any([parent, lifetime.signal, AbortSignal.timeout(6_000)]);
  const response = await fetch(`${plan.config.site}${PATH_CHECK}?challenge=${challenge}`, {
    signal,
    cache: "no-store",
    redirect: "error",
  });
  const bytes = await readBytes(response, PATH_BYTES, signal);
  const result = parsePathResult(JSON.parse(new TextDecoder().decode(bytes)));
  if (
    !result ||
    result.path.challenge !== challenge ||
    result.path.releaseID !== release.id ||
    !result.path.ingressRegion ||
    result.path.toPublisher.delivery !== "relay" ||
    !result.path.toPublisher.relayRegion ||
    result.path.toPublisher.relayPublisherTransport !== "wss"
  )
    throw new Error("current browser publisher path is not observable");
  emit("path", { stage, ...result });
}
await pathSample(lifetime.signal);
emit("ready");
const second = await messages.next();
clearTimeout(startupTimer);
const startAt: unknown = second.done ? undefined : JSON.parse(second.value);
if (
  typeof startAt !== "number" ||
  !Number.isSafeInteger(startAt) ||
  startAt < Date.now() ||
  startAt > Date.now() + 30_000
)
  throw new Error("invalid campaign start barrier");
let ownerTimer: ReturnType<typeof setTimeout> | undefined;
const heartbeat = () => {
  clearTimeout(ownerTimer);
  ownerTimer = setTimeout(() => lifetime.abort(), 15_000);
};
heartbeat();
const closing = (async () => {
  for (let message = await messages.next(); !message.done; message = await messages.next()) {
    if (message.value !== '"heartbeat"') lifetime.abort();
    else heartbeat();
  }
})();
void closing.catch(() => lifetime.abort());
const deadline = setTimeout(
  () => lifetime.abort(),
  Math.max(1, startAt + plan.seconds * 1_000 + 6_000 - Date.now()),
);
const connections = readerConnections(
  plan.config.connections === "reuse",
  plan.config.concurrencyPerReader,
);
const lag = monitorEventLoopDelay({ resolution: 20 });
lag.enable();
let cpu = process.cpuUsage();
let measured = performance.now();
let completed = 0;
let passed = true;
const statistics = periodic(
  5_000,
  async () => {
    const next = process.cpuUsage();
    emit("generator", {
      cpuCores:
        (next.user + next.system - cpu.user - cpu.system) /
        ((performance.now() - measured) * 1_000),
      memory: process.memoryUsage(),
      eventLoopP99Ms: lag.percentile(99) / 1_000_000,
    });
    cpu = next;
    measured = performance.now();
    lag.reset();
  },
  (slots) => emit("generator_skipped", { slots }),
);
const paths = periodic(
  15_000,
  async (parent) => {
    try {
      await pathSample(parent);
    } catch {
      if (!parent.aborted && !lifetime.signal.aborted) {
        emit("path", { stage, result: null });
        lifetime.abort();
      }
    }
  },
  (slots) => {
    emit("path_skipped", { slots });
    lifetime.abort();
  },
);
let due = startAt;
try {
  for (const [number, settings] of plan.config.stages.entries()) {
    stage = number;
    if (lifetime.signal.aborted) break;
    emit("stage_start", { stage, globalRate: settings.rate, due });
    if (settings.rate === 0) {
      await delay(Math.max(0, due + settings.seconds * 1_000 - Date.now()), undefined, {
        signal: lifetime.signal,
      });
    } else {
      const result = await runArrivals({
        rate: settings.rate,
        durationMs: settings.seconds * 1_000,
        startAt: due,
        clock: Date.now,
        shard,
        concurrency: plan.config.concurrencyPerReader,
        signal: lifetime.signal,
        issue: (slot, signal) =>
          readerOpen(connections, new URL(plan.config.site), plan.assets, signal, (sample) =>
            emit("transfer", { stage, slot, ...sample }),
          ),
        record: (sample) => emit("arrival", { stage, ...sample }),
      });
      emit("stage_result", { stage, ...result });
      passed &&= result.successFraction >= 0.99;
    }
    completed++;
    due += settings.seconds * 1_000;
    if (!passed) break;
  }
} catch {
  passed = false;
} finally {
  const interrupted = lifetime.signal.aborted;
  lifetime.abort();
  clearTimeout(deadline);
  clearTimeout(ownerTimer);
  const joined = await Promise.allSettled([statistics(), paths()]);
  if (joined.some((result) => result.status === "rejected")) passed = false;
  connections.close();
  lag.disable();
  emit("end", { complete: !interrupted && completed === plan.config.stages.length, passed });
  input.close();
  await closing;
  clearTimeout(ownerTimer);
}
