import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { channel } from "node:diagnostics_channel";
import { TLSSocket } from "node:tls";
import { Socket } from "node:net";
import type { Host } from "../src/peers/host.ts";
import { canceledBy } from "../src/diagnostics.ts";
import { networkFailure } from "./connection-diagnostics.ts";
import { campaignPath, unknownCampaignPath } from "./campaign-path.ts";
import { observeCampaignConnection, type CampaignConnection } from "./campaign-connection.ts";

type Workload = "presence" | "verification";
type Trace = {
  requestID: string;
  workload: Workload;
  runID: string;
  began: number;
  startedAt: number;
  signal: AbortSignal | null | undefined;
  stage: "fetch" | "connecting" | "transport_ready" | "request_sent" | "response_headers";
  status: number | null;
  connectStartedMs?: number;
  transportReadyMs?: number;
  requestSentMs?: number;
  responseHeadersMs?: number;
  connectionID?: string;
  connectAttemptID?: string;
  connectionReused?: boolean;
  tlsSessionReused?: boolean;
  alpn?: "http/1.1" | "h2" | null;
  visitorID?: string;
  abortMs?: number;
  abortCauses?: ReturnType<typeof networkFailure>;
  finished: boolean;
};
type Connection = { id: string; uses: number; began?: number; ready: number };

// observe the existing fetch transport. no custom dispatcher, TLS settings,
// retries, extra requests, or different deadlines change the measured workload.
export function campaignFetch(record: (event: string, fields: object) => void, get = fetch) {
  const scope = new AsyncLocalStorage<Trace>();
  const requests = new WeakMap<object, Trace>();
  const connections = new WeakMap<TLSSocket, Connection>();
  const observedConnections = new WeakMap<Socket, CampaignConnection>();
  const openConnections = new Set<CampaignConnection>();
  const active = new Set<Trace>();
  const abortListeners = new WeakMap<Trace, () => void>();
  const subscriptions: (() => void)[] = [];
  let observationFailures = 0;
  const elapsed = (trace: Trace) => performance.now() - trace.began;
  function finish(trace: Trace, error?: unknown, incomplete = false) {
    if (trace.finished) return;
    trace.finished = true;
    active.delete(trace);
    abortListeners.get(trace)?.();
    abortListeners.delete(trace);
    const { began: _began, signal, finished: _finished, ...fields } = trace;
    record("request_trace", {
      ...fields,
      totalMs: elapsed(trace),
      outcome: incomplete
        ? "unobserved"
        : error === undefined
          ? "complete"
          : signal && canceledBy(error, signal)
            ? signal.reason instanceof Error && signal.reason.name === "TimeoutError"
              ? "deadline"
              : "canceled"
            : "failed",
      causes: networkFailure(error),
    });
  }
  function subscribe(name: string, receive: (message: Record<string, unknown>) => void) {
    const topic = channel(name);
    const listener = (message: unknown) => {
      try {
        if (message && typeof message === "object") receive(message as Record<string, unknown>);
      } catch {
        // a diagnostics subscriber must never throw into the observed transport.
        observationFailures++;
      }
    };
    topic.subscribe(listener);
    subscriptions.push(() => topic.unsubscribe(listener));
  }
  const requestTrace = (message: Record<string, unknown>) =>
    message.request && typeof message.request === "object"
      ? requests.get(message.request)
      : undefined;
  subscribe("net.client.socket", (message) => {
    const trace = scope.getStore();
    const socket = message.socket;
    if (!trace || trace.finished || !(socket instanceof Socket)) return;
    if (observedConnections.has(socket)) return;
    const observed = observeCampaignConnection(
      socket,
      trace,
      record,
      () => observationFailures++,
      () => openConnections.delete(observed),
    );
    observedConnections.set(socket, observed);
    openConnections.add(observed);
    // this names the request that initiated setup, not proof that a queued
    // request eventually used this socket. sendHeaders records actual use.
    trace.connectAttemptID = observed.id;
  });
  subscribe("undici:request:create", (message) => {
    const trace = scope.getStore();
    if (trace && message.request && typeof message.request === "object")
      requests.set(message.request, trace);
  });
  subscribe("undici:client:beforeConnect", () => {
    const trace = scope.getStore();
    if (!trace || trace.finished) return;
    trace.stage = "connecting";
    trace.connectStartedMs = elapsed(trace);
  });
  subscribe("undici:client:connected", (message) => {
    if (!(message.socket instanceof TLSSocket)) return;
    const trace = scope.getStore();
    if (trace && !trace.finished) trace.stage = "transport_ready";
    connections.set(message.socket, {
      id: observedConnections.get(message.socket)?.id ?? randomUUID(),
      uses: 0,
      ...(trace?.connectStartedMs === undefined
        ? {}
        : { began: trace.began + trace.connectStartedMs }),
      ready: performance.now(),
    });
  });
  subscribe("undici:client:sendHeaders", (message) => {
    const trace = requestTrace(message);
    if (!trace || trace.finished) return;
    trace.stage = "request_sent";
    trace.requestSentMs = elapsed(trace);
    if (!(message.socket instanceof TLSSocket)) return;
    const connection = connections.get(message.socket);
    if (connection) {
      trace.connectionID = connection.id;
      trace.connectionReused = connection.uses++ > 0;
      if (!trace.connectionReused && connection.ready >= trace.began) {
        trace.transportReadyMs = connection.ready - trace.began;
        if (connection.began !== undefined && connection.began >= trace.began)
          trace.connectStartedMs = connection.began - trace.began;
      }
    }
    trace.tlsSessionReused = message.socket.isSessionReused();
    const alpn = message.socket.alpnProtocol;
    trace.alpn = alpn === "h2" || alpn === "http/1.1" ? alpn : null;
  });
  subscribe("undici:request:headers", (message) => {
    const trace = requestTrace(message);
    if (!trace || trace.finished) return;
    trace.stage = "response_headers";
    trace.responseHeadersMs = elapsed(trace);
    const response = message.response;
    if (response && typeof response === "object" && "statusCode" in response) {
      const status = response.statusCode;
      if (typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599)
        trace.status = status;
      if ("headers" in response && Array.isArray(response.headers)) {
        const headers = response.headers;
        for (let i = 0; i + 1 < Math.min(headers.length, 256); i += 2) {
          const name = headers[i];
          const value = headers[i + 1];
          if (
            Buffer.isBuffer(name) &&
            name.toString("ascii").toLowerCase() === "tnl-visitor-connection-id" &&
            Buffer.isBuffer(value) &&
            /^vc_[A-Za-z0-9]{22}$/.test(value.toString("ascii"))
          )
            trace.visitorID = value.toString("ascii");
        }
      }
    }
  });
  subscribe("undici:request:trailers", (message) => {
    const trace = requestTrace(message);
    if (trace) finish(trace);
  });
  subscribe("undici:request:error", (message) => {
    const trace = requestTrace(message);
    if (trace) finish(trace, message.error);
  });
  return {
    fetch(workload: Workload, host: Pick<Host, "runID">): typeof fetch {
      return async (input, init) => {
        const trace: Trace = {
          requestID: randomUUID(),
          workload,
          runID: host.runID,
          began: performance.now(),
          startedAt: Date.now(),
          signal: init?.signal,
          stage: "fetch",
          status: null,
          finished: false,
        };
        active.add(trace);
        const aborted = () => {
          trace.abortMs = elapsed(trace);
          trace.abortCauses = networkFailure(trace.signal?.reason);
        };
        if (trace.signal?.aborted) aborted();
        else if (trace.signal) {
          trace.signal.addEventListener("abort", aborted, { once: true });
          abortListeners.set(trace, () => trace.signal?.removeEventListener("abort", aborted));
        }
        return scope.run(trace, async () => {
          let response: Response;
          try {
            response = await get(input, init);
          } catch (cause) {
            finish(trace, cause);
            record("traffic_path", {
              workload,
              requestID: trace.requestID,
              runID: host.runID,
              status: null,
              path: unknownCampaignPath(),
            });
            throw cause;
          }
          const visitor = response.headers.get("Tnl-Visitor-Connection-Id");
          if (visitor && /^vc_[A-Za-z0-9]{22}$/.test(visitor)) trace.visitorID = visitor;
          record("traffic_path", {
            workload,
            requestID: trace.requestID,
            runID: host.runID,
            status: response.status,
            path: campaignPath(response.headers),
          });
          return response;
        });
      };
    },
    close() {
      for (const unsubscribe of subscriptions) unsubscribe();
      for (const trace of active) finish(trace, undefined, true);
      for (const connection of openConnections) connection.close();
      scope.disable();
      return { observationFailures };
    },
  };
}
