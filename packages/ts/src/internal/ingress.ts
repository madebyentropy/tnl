import * as z from "zod";
import { TnlError, TnlCleanupError, privateTnlError } from "../errors.js";
import { hostnameSchema } from "./values.js";

export const ingressProtocol = "tnl-ingress-v1";
const path = "/tnl/v1/ingress";
const maximumDiscoveryBytes = 64 * 1024;
const maximumResultBytes = 4096;
const operationMs = 10_000;
const cleanupMs = 2_000;
const concurrency = 4;

// preserve an explicit :443 too; URL.origin normalizes it away.
const originSchema = z
  .string()
  .max(2048)
  .refine((value) => {
    const url = URL.parse(value);
    return (
      url !== null &&
      url.protocol === "https:" &&
      (url.port === "" || Number(url.port) > 0) &&
      value ===
        `https://${url.hostname}${url.port ? `:${url.port}` : value.endsWith(":443") ? ":443" : ""}` &&
      hostnameSchema.safeParse(url.hostname).success
    );
  });
const regionSchema = z
  .string()
  .regex(/^(?:local|[a-z][a-z0-9-]*:[a-z0-9][a-z0-9-]*)$/)
  .max(63);
const entrypointSchema = z.strictObject({ url: originSchema, region: regionSchema.nullable() });
const discoverySchema = z.object({
  ingress_entrypoints: z.array(entrypointSchema).max(16).exactOptional(),
});
const resultSchema = z.strictObject({
  schema: z.literal(1),
  ingress_id: z.string().min(1).max(256).regex(/^\S+$/),
  ingress_run_id: z.string().regex(/^ir_[A-Za-z0-9]{22}$/),
  region: regionSchema.nullable(),
  rtt_ms: z.number().positive().max(2000),
  measured_at: z.iso.datetime({ offset: true }),
});
const optionsSchema = z.strictObject({
  controlUrl: originSchema.exactOptional(),
  signal: z.instanceof(AbortSignal).exactOptional(),
});

export interface IngressOptions {
  readonly controlUrl?: string;
  readonly signal?: AbortSignal;
}

export interface IngressMeasurement {
  readonly url: string;
  readonly region: string | null;
  readonly rttMs: number;
  readonly ingressId: string;
  readonly ingressRunId: string;
  readonly measuredAt: string;
}

export interface IngressProbeSocket {
  readonly readyState: number;
  addEventListener(type: string, listener: EventListener): void;
  removeEventListener(type: string, listener: EventListener): void;
  close(code?: number): void;
}

export interface IngressProbeConnection {
  readonly socket: IngressProbeSocket;
  readonly subprotocol: () => string;
  // Workers must accept the upgraded socket after listeners are attached.
  readonly start: () => void;
}

type OpenProbe = (url: string, signal: AbortSignal) => Promise<IngressProbeConnection>;
export type IngressFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export const browserIngressProbe: OpenProbe = async (url) => {
  const socket = new WebSocket(url, ingressProtocol);
  return { socket, subprotocol: () => socket.protocol, start: () => {} };
};

async function discovery(response: Response, signal: AbortSignal): Promise<unknown> {
  if (response.body === null) throw new TnlError("sdk.ingress_unavailable");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let canceled: Promise<void> | undefined;
  let failure: unknown;
  let value: unknown;
  let complete = false;
  const abort = () => {
    canceled ??= closeDiscovery(reader);
  };
  signal.addEventListener("abort", abort, { once: true });
  try {
    signal.throwIfAborted();
    if (response.status !== 200) throw new TnlError("sdk.ingress_unavailable");
    for (;;) {
      const chunk = await reader.read();
      signal.throwIfAborted();
      if (chunk.done) {
        complete = true;
        break;
      }
      size += chunk.value.byteLength;
      if (size > maximumDiscoveryBytes) {
        throw new TnlError("sdk.ingress_unavailable");
      }
      chunks.push(chunk.value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch (error) {
    failure = signal.aborted ? signal.reason : error;
  }
  signal.removeEventListener("abort", abort);
  if (!complete) abort();
  try {
    await canceled;
  } catch (cleanup) {
    if (failure !== undefined) throw new TnlCleanupError(failure, cleanup);
    throw cleanup;
  } finally {
    reader.releaseLock();
  }
  if (failure !== undefined) throw failure;
  return value;
}

export async function closeIngressBody(body: ReadableStream<Uint8Array> | null): Promise<void> {
  if (body === null) return;
  const reader = body.getReader();
  try {
    await closeDiscovery(reader);
  } finally {
    reader.releaseLock();
  }
}

async function closeDiscovery(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      reader.cancel(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new TnlError("sdk.ingress_cleanup_failed")), cleanupMs);
      }),
    ]);
  } catch {
    throw new TnlError("sdk.ingress_cleanup_failed");
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function cleanupFailed(error: unknown): boolean {
  return (
    (error instanceof TnlError && error.code === "sdk.ingress_cleanup_failed") ||
    (error instanceof TnlCleanupError && error.errors.some(cleanupFailed))
  );
}

async function probe(
  origin: string,
  signal: AbortSignal,
  open: OpenProbe,
): Promise<IngressMeasurement> {
  signal.throwIfAborted();
  const connection = await open(`${origin.replace(/^https:/, "wss:")}${path}`, signal);
  const { socket } = connection;
  let result: IngressMeasurement | undefined;
  let failure: unknown;
  let closeTimer: ReturnType<typeof setTimeout> | undefined;
  let finish!: () => void;
  const closed = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const close = () => {
    if (socket.readyState === 3) {
      finish();
      return;
    }
    if (closeTimer !== undefined) return;
    closeTimer = setTimeout(() => {
      failure = new TnlError("sdk.ingress_cleanup_failed");
      finish();
    }, cleanupMs);
    try {
      socket.close(1000);
    } catch {
      failure = new TnlError("sdk.ingress_cleanup_failed");
      finish();
    }
  };
  const fail = (error: unknown) => {
    failure ??= error;
    close();
  };
  const opened: EventListener = () => {
    if (connection.subprotocol() !== ingressProtocol) fail(new TnlError("sdk.ingress_unavailable"));
  };
  const message: EventListener = (event) => {
    if (
      connection.subprotocol() !== ingressProtocol ||
      !("data" in event) ||
      typeof event.data !== "string" ||
      new TextEncoder().encode(event.data).byteLength > maximumResultBytes ||
      result !== undefined
    ) {
      fail(new TnlError("sdk.ingress_unavailable"));
      return;
    }
    try {
      const data = resultSchema.parse(JSON.parse(event.data) as unknown);
      const measuredAt = Date.parse(data.measured_at);
      if (measuredAt > Date.now() + 5000 || measuredAt < Date.now() - 60_000) {
        throw new TnlError("sdk.ingress_unavailable");
      }
      result = Object.freeze({
        url: origin,
        region: data.region,
        rttMs: data.rtt_ms,
        ingressId: data.ingress_id,
        ingressRunId: data.ingress_run_id,
        measuredAt: data.measured_at,
      });
      close();
    } catch {
      fail(new TnlError("sdk.ingress_unavailable"));
    }
  };
  const error: EventListener = () => {
    // workerd can report a transport error between a complete result and a
    // normal close. the result remains valid, but closure must still finish.
    if (result !== undefined) close();
    else fail(new TnlError("sdk.ingress_unavailable"));
  };
  const ended: EventListener = () => finish();
  const abort = () => fail(signal.reason);
  for (const [type, listener] of [
    ["open", opened],
    ["message", message],
    ["error", error],
    ["close", ended],
  ] as const) {
    socket.addEventListener(type, listener);
  }
  signal.addEventListener("abort", abort, { once: true });
  try {
    try {
      connection.start();
    } catch (error) {
      fail(error);
    }
    if (socket.readyState === 1) opened(new Event("open"));
    if (socket.readyState === 3) finish();
    if (signal.aborted) abort();
    await closed;
    if (failure !== undefined) throw failure;
    if (result === undefined || socket.readyState !== 3)
      throw new TnlError("sdk.ingress_unavailable");
    return result;
  } finally {
    if (closeTimer !== undefined) clearTimeout(closeTimer);
    signal.removeEventListener("abort", abort);
    for (const [type, listener] of [
      ["open", opened],
      ["message", message],
      ["error", error],
      ["close", ended],
    ] as const) {
      socket.removeEventListener(type, listener);
    }
  }
}

export function createIngress(
  open: OpenProbe = browserIngressProbe,
  fetchDiscovery: IngressFetch = fetch,
) {
  return async (options: IngressOptions = {}): Promise<IngressMeasurement> => {
    const selected = optionsSchema.safeParse(options);
    if (!selected.success) throw new TnlError("sdk.configuration_invalid");
    const caller = selected.data.signal;
    caller?.throwIfAborted();
    const signal = AbortSignal.any([AbortSignal.timeout(operationMs), ...(caller ? [caller] : [])]);
    const deadline = performance.now() + operationMs;
    const stop = new AbortController();
    const workSignal = AbortSignal.any([signal, stop.signal]);
    const results: IngressMeasurement[] = [];
    const failures: unknown[] = [];
    try {
      const response = await fetchDiscovery(
        `${selected.data.controlUrl ?? "https://control.tnl.dev"}/v1/discovery`,
        {
          signal,
          credentials: "omit",
          redirect: "error",
          cache: "no-store",
        },
      );
      const facts = discoverySchema.parse(await discovery(response, signal));
      const origins = [...new Set(facts.ingress_entrypoints?.map((entry) => entry.url) ?? [])];
      // reserve a fair share for queued origins instead of letting the first
      // four stalled connections consume every candidate's measurement budget.
      const batches = Math.max(1, Math.ceil(origins.length / concurrency));
      const candidateMs = Math.max(
        1,
        Math.floor((deadline - performance.now() - cleanupMs * (batches - 1)) / batches),
      );
      let next = 0;
      await Promise.all(
        Array.from({ length: Math.min(concurrency, origins.length) }, async () => {
          while (next < origins.length && !workSignal.aborted) {
            const origin = origins[next++];
            if (origin === undefined) break;
            try {
              results.push(
                await probe(
                  origin,
                  AbortSignal.any([workSignal, AbortSignal.timeout(candidateMs)]),
                  open,
                ),
              );
            } catch (error) {
              failures.push(error);
              // an unclosed socket still consumes capacity. stop admission and
              // join the other active probes, rather than replacing that slot.
              if (cleanupFailed(error)) stop.abort();
            }
          }
        }),
      );
      const cleanupFailures = failures.filter(cleanupFailed);
      const cleanupFailure =
        cleanupFailures.length > 1
          ? new TnlCleanupError(
              cleanupFailures[0],
              new AggregateError(cleanupFailures.slice(1), "ingress measurement cleanup failed"),
            )
          : cleanupFailures[0];
      if (cleanupFailure !== undefined) {
        if (caller?.aborted) throw new TnlCleanupError(caller.reason, cleanupFailure);
        throw cleanupFailure;
      }
      caller?.throwIfAborted();
      results.sort((a, b) => a.rttMs - b.rttMs || (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));
      const best = results[0];
      if (best === undefined) throw new TnlError("sdk.ingress_unavailable");
      return best;
    } catch (error) {
      if (error instanceof TnlCleanupError) throw error;
      if (cleanupFailed(error)) {
        if (caller?.aborted) throw new TnlCleanupError(caller.reason, error);
        throw error;
      }
      caller?.throwIfAborted();
      if (error instanceof TnlError) throw error;
      throw privateTnlError("sdk.ingress_unavailable", error);
    }
  };
}

export const ingress = createIngress();
