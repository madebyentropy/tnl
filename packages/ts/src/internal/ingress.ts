import * as z from "zod";
import { TnlError, TnlCleanupError, privateTnlError } from "../errors.js";
import { hostnameSchema } from "./values.js";

const protocol = "tnl-ingress-v1";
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
  const socket = new WebSocket(url, protocol);
  return { socket, subprotocol: () => socket.protocol, start: () => {} };
};

async function discovery(response: Response, signal: AbortSignal): Promise<unknown> {
  if (!response.ok || response.body === null) {
    await response.body?.cancel();
    throw new TnlError("sdk.ingress_unavailable");
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let canceled: Promise<void> | undefined;
  const abort = () => {
    canceled = reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", abort, { once: true });
  try {
    signal.throwIfAborted();
    for (;;) {
      const chunk = await reader.read();
      signal.throwIfAborted();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > maximumDiscoveryBytes) {
        await reader.cancel();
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
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } finally {
    signal.removeEventListener("abort", abort);
    if (signal.aborted && canceled === undefined) abort();
    await canceled;
    reader.releaseLock();
  }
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
    if (connection.subprotocol() !== protocol) fail(new TnlError("sdk.ingress_unavailable"));
  };
  const message: EventListener = (event) => {
    if (
      connection.subprotocol() !== protocol ||
      !("data" in event) ||
      typeof event.data !== "string" ||
      event.data.length > maximumResultBytes ||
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
      let next = 0;
      await Promise.all(
        Array.from({ length: Math.min(concurrency, origins.length) }, async () => {
          while (next < origins.length && !signal.aborted) {
            const origin = origins[next++];
            if (origin === undefined) break;
            try {
              results.push(await probe(origin, signal, open));
            } catch (error) {
              failures.push(error);
            }
          }
        }),
      );
      const cleanupFailure = failures.find(
        (error) => error instanceof TnlError && error.code === "sdk.ingress_cleanup_failed",
      );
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
      caller?.throwIfAborted();
      if (error instanceof TnlError) throw error;
      throw privateTnlError("sdk.ingress_unavailable", error);
    }
  };
}

export const ingress = createIngress();
