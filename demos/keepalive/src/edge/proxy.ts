import { parseMessage, type GossipMessage } from "../peers/gossip.ts";
import { PEERS_PATH, SHARED_HOST, hostIdentity, runIDSchema } from "../peers/host.ts";
import { MAX_MESSAGE_BYTES } from "../peers/report.ts";
import { contentType, readAssetResponse, readJSON, type Release } from "../release.ts";
import { NO_HOST_HEADER, PEER_DISCOVERY_MS } from "../network.ts";
import { safeCauses } from "../diagnostics.ts";
import {
  PATH_CHECK,
  PATH_BYTES,
  validPathChallenge,
  parsePathObservation,
  observePath,
} from "../path.ts";
import { pagePathTiming } from "../path-display.ts";
import {
  clientRTT,
  edgeColo,
  edgeRayID,
  ingressObserver,
  matchingIngressRTT,
  type MeasureIngress,
} from "./path.ts";

export function siteHeaders(type = "application/octet-stream") {
  return {
    // do not let the edge inject scripts or change the checked response bytes.
    "Cache-Control": "no-store, no-transform",
    "Content-Type": type,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
      "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src blob:; " +
      "style-src 'self'; font-src 'self'; img-src 'self'; connect-src https: wss: 'self'; " +
      "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  };
}

function unavailable(discoveredNoHost = false) {
  // keep empty navigations from becoming downloads in Safari.
  return new Response(null, {
    status: 503,
    headers: {
      ...siteHeaders("text/html; charset=utf-8"),
      ...(discoveredNoHost ? { [NO_HOST_HEADER]: "1" } : {}),
    },
  });
}

const ATTEMPTS = 3;
const ALTERNATE_AFTER_MS = 2_000;
const REFRESH_MS = 10_000;
const STALE_MS = 60_000;
const COOLDOWN_MS = 5_000;
const MAX_KNOWN_HOSTS = 5_000;
const ASSET_SEARCH_MS = 20_000;
const ASSET_READ_MS = 6_000;

type Retain = (work: Promise<void>) => void;
export type ProxyAttemptStart = {
  requestID: string;
  releaseID: string;
  attempt: number;
  requestedOrigin: string;
  requestedRunID: string | null;
  path: string;
  startedAtUnixMS: number;
};
type AttemptStart = Omit<ProxyAttemptStart, "requestID" | "releaseID">;
type ReadAttempt = AttemptStart & {
  stage: "headers" | "body";
  result: "verified" | "invalid" | "status" | "deadline" | "canceled" | "transport";
  status: number | null;
  headersMs: number | null;
  totalMs: number;
  runID: string | null;
  visitorConnectionID: string | null;
  ingressRunID: string | null;
  causes?: ReturnType<typeof safeCauses>;
};
type ReadTrace = {
  attempts: ReadAttempt[];
  next: number;
  start: (attempt: AttemptStart) => void;
};
export type ProxyRead = {
  requestID: string;
  releaseID: string;
  startedAtUnixMS: number;
  rayID: string | null;
  edgeColo: string | null;
  clientRTTMs: number | null;
  requestAborted: boolean;
  path: string;
  status: number | null;
  totalMs: number;
  attempts: ReadAttempt[];
};
type Candidate = {
  runID: string;
  name: string | undefined;
  run: bigint;
  sequence: number;
  seenAt: number;
  endsAt: number;
  retryAt: number;
  stopped: boolean;
};

export function createProxy(
  release: Release,
  fetchHost = fetch,
  measureIngress?: MeasureIngress,
  record?: (sample: ProxyRead) => void,
  recordAttempt?: (sample: ProxyAttemptStart) => void,
) {
  const ingress = ingressObserver(measureIngress);
  const assets = new Map(release.assets.map((asset) => [asset.path, asset]));
  const known = new Map<string, Candidate>();
  let cursor = Math.floor(Math.random() * MAX_KNOWN_HOSTS);
  let refreshCursor = cursor;
  let refreshAt = 0;
  let refreshing = false;
  let audience: { until: number; message: GossipMessage } | undefined;
  let liveRevision = 0;
  let outageRevision = 0;

  function remember(message: GossipMessage, now: number) {
    for (const host of [message.from, ...message.changes]) {
      const current = known.get(host.origin);
      const run = BigInt(host.runNumber);
      if (
        current !== undefined &&
        (run < current.run ||
          (run === current.run && (current.stopped || host.seq <= current.sequence)))
      ) {
        continue;
      }
      if (known.size < MAX_KNOWN_HOSTS || current !== undefined)
        known.set(host.origin, {
          runID: host.runID,
          name: host.name,
          run,
          sequence: host.seq,
          seenAt: Math.max(
            current?.run === run ? current.seenAt : 0,
            Math.min(now, host.reportedAt),
          ),
          endsAt: host.endsAt ?? Infinity,
          retryAt: current?.run === run ? current.retryAt : 0,
          stopped: host.left,
        });
    }
  }

  function candidates(now: number) {
    const origins: string[] = [];
    for (const [origin, host] of known) {
      if (host.endsAt <= now || host.seenAt + STALE_MS <= now) known.delete(origin);
      else if (!host.stopped && host.retryAt <= now) origins.push(origin);
    }
    return origins;
  }

  async function get<T>(
    origin: string,
    path: string,
    signal: AbortSignal,
    check: (response: Response) => Promise<T>,
    trace?: ReadTrace,
  ) {
    const started = performance.now();
    const observation: AttemptStart | undefined =
      trace !== undefined && trace.next < 8
        ? {
            attempt: ++trace.next,
            requestedOrigin: new URL(origin).origin,
            requestedRunID: known.get(origin)?.runID ?? null,
            path,
            startedAtUnixMS: Date.now(),
          }
        : undefined;
    if (observation !== undefined) trace?.start(observation);
    let response: Response | undefined;
    let stage: ReadAttempt["stage"] = "headers";
    let result: ReadAttempt["result"] = "transport";
    let headersMs: number | null = null;
    let causes: ReturnType<typeof safeCauses> | undefined;
    try {
      response = await fetchHost(new URL(path, origin), {
        cache: "no-store",
        credentials: "omit",
        redirect: "manual",
        signal,
      });
      headersMs = performance.now() - started;
      stage = "body";
      const value = await check(response);
      signal.throwIfAborted();
      result = value === undefined ? "invalid" : "verified";
      return value;
    } catch (error) {
      causes = safeCauses(error);
      if (
        signal.aborted &&
        signal.reason instanceof DOMException &&
        signal.reason.name === "TimeoutError"
      )
        result = "deadline";
      else if (signal.aborted) result = "canceled";
      else if (response !== undefined && response.status !== 200) result = "status";
      else if (
        error instanceof SyntaxError ||
        (error instanceof Error &&
          [
            "Response does not match the release.",
            "Response size does not match.",
            "Response exceeds limit.",
            "Response has no body.",
          ].includes(error.message))
      )
        result = "invalid";
      return undefined;
    } finally {
      if (response?.bodyUsed === false) await response.body?.cancel().catch(() => {});
      const id = (name: string, pattern: RegExp) => {
        const value = response?.headers.get(name);
        return value !== undefined && value !== null && pattern.test(value) ? value : null;
      };
      if (trace !== undefined && observation !== undefined)
        trace.attempts.push({
          ...observation,
          stage,
          result,
          status: response?.status ?? null,
          headersMs,
          totalMs: performance.now() - started,
          runID: id("Tnl-Service-Run-Id", /^srun_[A-Za-z0-9]{22}$/),
          visitorConnectionID: id("Tnl-Visitor-Connection-Id", /^vc_[A-Za-z0-9]{22}$/),
          ingressRunID: id("Tnl-Ingress-Run-Id", /^ir_[A-Za-z0-9]{22}$/),
          ...(causes === undefined ? {} : { causes }),
        });
    }
  }

  async function probe(origin: string, shared: boolean, parent?: AbortSignal, trace?: ReadTrace) {
    const revision = outageRevision;
    const timeout = AbortSignal.timeout(3_000);
    const signal = parent === undefined ? timeout : AbortSignal.any([parent, timeout]);
    return get(
      origin,
      PEERS_PATH,
      signal,
      async (response) => {
        const body = await readJSON(response, MAX_MESSAGE_BYTES, signal);
        const now = Date.now();
        const message = parseMessage(body, release.id, now);
        if (message === undefined || (!shared && origin !== message.from.origin)) return undefined;
        if (revision === outageRevision) remember(message, now);
        if (message.from.left || (message.from.endsAt ?? Infinity) <= now) return undefined;
        if (revision !== outageRevision) return message;
        liveRevision++;
        const current = known.get(message.from.origin);
        if (
          current?.run === BigInt(message.from.runNumber) &&
          current.sequence === message.from.seq
        ) {
          current.retryAt = 0;
          if (message.audience !== undefined)
            audience = { until: Math.min(now, message.from.reportedAt) + STALE_MS, message };
        }
        return message;
      },
      trace,
    );
  }

  function refresh(origins: string[], retain?: Retain, sharedHost?: string) {
    const now = Date.now();
    if (retain === undefined || refreshing || now < refreshAt) return;
    const origin = origins[refreshCursor % origins.length] ?? sharedHost;
    if (origin === undefined) return;
    refreshCursor++;
    refreshing = true;
    refreshAt = now + REFRESH_MS + Math.floor(Math.random() * 2_000);
    // only share the resulting data across requests, not a fetch owned by one request.
    retain(
      probe(origin, origin === sharedHost)
        .then((message) => {
          if (message === undefined) coolDown(origin);
        })
        .finally(() => {
          refreshing = false;
        }),
    );
  }

  function coolDown(origin: string) {
    const host = known.get(origin);
    if (host !== undefined) host.retryAt = Date.now() + COOLDOWN_MS;
  }

  async function fromHost(
    request: Request,
    sharedHost: string,
    retain: Retain | undefined,
    read: (
      origin: string,
      signal: AbortSignal,
      identify: (runID: string) => void,
    ) => Promise<Response | undefined>,
    discover?: (message: GossipMessage) => Response,
    sharedFirst = false,
    trace?: ReadTrace,
  ): Promise<Response> {
    const searchMs = discover === undefined ? ASSET_SEARCH_MS : PEER_DISCOVERY_MS;
    const deadline = AbortSignal.any([request.signal, AbortSignal.timeout(searchMs)]);
    const revision = liveRevision;
    let discovered = false;
    const attempted = new Set<string>();
    const responding = new Set<string>();
    const available = () =>
      candidates(Date.now()).filter(
        (origin) => !attempted.has(origin) && !responding.has(known.get(origin)?.runID ?? ""),
      );
    const initial = candidates(Date.now());
    refresh(initial, retain, sharedFirst ? sharedHost : undefined);
    const attempt = async (
      origin: string,
      signal: AbortSignal,
      identify: (runID: string) => void,
    ) => {
      const response = await read(origin, signal, identify);
      if (response === undefined && !signal.aborted) coolDown(origin);
      return response;
    };
    const readAvailable = async (origin: string) => {
      if (discover !== undefined) return attempt(origin, deadline, () => {});
      const pending = new Map<
        string,
        {
          lifetime: AbortController;
          runID: () => string | undefined;
          work: Promise<{ origin: string; response: Response | undefined }>;
        }
      >();
      const launch = (origin: string) => {
        const lifetime = new AbortController();
        const signal = AbortSignal.any([deadline, lifetime.signal]);
        let respondingRunID: string | undefined;
        const work = attempt(origin, signal, (runID) => {
          respondingRunID = runID;
          responding.add(runID);
        }).then((response) => ({ origin, response }));
        const active = { origin, lifetime, work, runID: () => respondingRunID };
        pending.set(origin, active);
        return active;
      };
      const first = launch(origin);
      const all = [first];
      let timer: ReturnType<typeof setTimeout> | undefined;
      let winner: Response | undefined;
      let winnerOrigin: string | undefined;
      const failures: unknown[] = [];
      const fill = () => {
        // use the same bounded recovery path after failure and after a stall.
        while (pending.size < 2 && attempted.size < ATTEMPTS && !deadline.aborted) {
          const origins = available();
          const backup = origins[cursor % origins.length];
          if (backup === undefined) break;
          attempted.add(backup);
          all.push(launch(backup));
        }
      };
      try {
        const next = Symbol();
        const result = await Promise.race([
          first.work,
          new Promise<typeof next>((resolve) => {
            timer = setTimeout(() => resolve(next), ALTERNATE_AFTER_MS);
          }),
        ]);
        clearTimeout(timer);
        if (result !== next) {
          pending.delete(result.origin);
          winner = result.response;
          if (winner !== undefined) winnerOrigin = result.origin;
        }
        if (winner === undefined) {
          // a shared address is not a publisher identity. if it remains
          // unidentified, free its slot so recovery can try two distinct peers.
          // otherwise retain the viable read, or a sole publisher's budget.
          if (
            pending.has(first.origin) &&
            first.origin === sharedHost &&
            first.runID() === undefined &&
            available().length >= 2 &&
            ATTEMPTS - attempted.size >= 2
          ) {
            first.lifetime.abort();
            await first.work;
            pending.delete(first.origin);
          }
          // discovery may have learned peers since the first read started.
          fill();
          while (pending.size > 0) {
            const result = await Promise.race([...pending.values()].map(({ work }) => work));
            pending.delete(result.origin);
            if (result.response !== undefined) {
              winner = result.response;
              winnerOrigin = result.origin;
              break;
            }
            fill();
          }
        }
      } catch (error) {
        failures.push(error);
      } finally {
        clearTimeout(timer);
        for (const { origin, lifetime } of all) if (origin !== winnerOrigin) lifetime.abort();
        // the request owns both reads, including the discarded response.
        for (const result of await Promise.allSettled(all.map(({ work }) => work))) {
          if (result.status === "rejected") failures.push(result.reason);
          else if (result.value.response !== undefined && result.value.response !== winner) {
            try {
              await result.value.response.body?.cancel();
            } catch (error) {
              failures.push(error);
            }
          } else if (
            result.value.response === undefined &&
            winner !== undefined &&
            !deadline.aborted
          )
            coolDown(result.value.origin);
        }
      }
      if (failures.length > 0)
        throw new AggregateError([...new Set(failures)], "Could not finish alternate host reads.");
      return winner;
    };
    while (attempted.size < ATTEMPTS && !deadline.aborted) {
      let origins = available();
      let origin = origins[cursor % origins.length];
      // refresh discovery before the final attempt, or when no alias remains.
      // the saved roster may lag behind a turnover.
      if (sharedFirst && attempted.size === 0) origin = sharedHost;
      else if (!discovered && (origin === undefined || attempted.size === ATTEMPTS - 1)) {
        discovered = true;
        const message = await probe(sharedHost, true, deadline, trace);
        if (message !== undefined && discover !== undefined) return discover(message);
        origins = available();
        origin =
          attempted.size > 0 && message !== undefined && origins.includes(message.from.origin)
            ? message.from.origin
            : origins[cursor % origins.length];
      }
      if (origin === undefined || deadline.aborted) break;
      // ordinary assets use ingress's regional selection on their first read.
      // exact aliases remain the bounded alternatives and peer destinations.
      // pick the starting position synchronously so concurrent requests rotate too.
      if (attempted.size === 0) cursor++;
      attempted.add(origin);
      const response = await readAvailable(origin);
      if (response !== undefined) return response;
    }
    // a newer successful probe wins over an overlapping failed search.
    const noHost =
      discover !== undefined && discovered && !deadline.aborted && revision === liveRevision;
    if (noHost) {
      audience = undefined;
      outageRevision++;
    }
    return unavailable(noHost);
  }

  return {
    async path(request: Request, sharedHost = SHARED_HOST) {
      const params = new URL(request.url).searchParams;
      const challenge = params.get("challenge");
      if (request.method !== "GET" || params.size !== 1 || !validPathChallenge(challenge))
        return new Response(null, { status: 400 });
      const started = performance.now();
      const edge = edgeColo(request);
      let attempts = 0;
      const lifetime = AbortSignal.any([request.signal, AbortSignal.timeout(6_000)]);
      const response = await fromHost(
        new Request(request, { signal: lifetime }),
        sharedHost,
        undefined,
        async (origin, parent) => {
          attempts++;
          const runID = known.get(origin)?.runID;
          const signal = AbortSignal.any([parent, AbortSignal.timeout(2_000)]);
          return get(origin, `${PATH_CHECK}?challenge=${challenge}`, signal, async (upstream) => {
            const parsed = parsePathObservation(await readJSON(upstream, PATH_BYTES, signal));
            if (
              !parsed ||
              parsed.challenge !== challenge ||
              parsed.releaseID !== release.id ||
              parsed.runID !== runID
            )
              return undefined;
            return Response.json(
              {
                path: parsed,
                host: new URL(origin).hostname,
                edge,
                attempts,
                elapsedMs: Math.round(performance.now() - started),
              },
              { headers: siteHeaders("application/json") },
            );
          });
        },
      );
      return response;
    },
    audience(request: Request, retain: Retain) {
      if (request.method !== "GET" || new URL(request.url).search !== "")
        return new Response(null, { status: 404 });
      const now = Date.now();
      // share only a bounded observation. a crowd reading it must not send a
      // probe per tab, or keep reporting an old audience after the host stops.
      if (!refreshing && now >= refreshAt) refresh(candidates(now), retain);
      const message = audience?.message;
      const host = message && known.get(message.from.origin);
      if (
        !audience ||
        now >= audience.until ||
        !message?.audience ||
        !host ||
        host.stopped ||
        host.run !== BigInt(message.from.runNumber) ||
        host.endsAt <= now ||
        host.retryAt > now
      )
        return new Response(null, { status: 204, headers: siteHeaders("application/json") });
      return Response.json(
        {
          ...message.audience,
          releaseID: release.id,
          startedAt: message.startedAt,
          host: hostIdentity(message.from),
        },
        { headers: siteHeaders("application/json") },
      );
    },
    async file(request: Request, sharedHost = SHARED_HOST, retain?: Retain) {
      const { pathname, search } = new URL(request.url);
      const asset = assets.get(pathname === "/" ? "/index.html" : pathname);
      if (
        request.method !== "GET" ||
        search !== "" ||
        asset === undefined ||
        pathname.startsWith("/hosting/")
      ) {
        return new Response(null, { status: 404 });
      }
      const started = performance.now();
      const startedAtUnixMS = Date.now();
      const suppliedID = request.headers.get("X-Keepalive-Request");
      const requestID = validPathChallenge(suppliedID) ? suppliedID : crypto.randomUUID();
      const attempts: ReadAttempt[] = [];
      const trace: ReadTrace = {
        attempts,
        next: 0,
        start: (attempt) => recordAttempt?.({ requestID, releaseID: release.id, ...attempt }),
      };
      let measurement: Awaited<ReturnType<typeof ingress>>;
      // waitUntil owns the bounded probe and its cleanup. only a measurement
      // already complete when HTML is ready may contribute to its diagram.
      if (asset.path === "/index.html" && retain !== undefined)
        retain(
          ingress(request.signal).then((sample) => {
            measurement = sample;
          }),
        );
      const read = (origin: string, deadline: AbortSignal, identify: (runID: string) => void) => {
        const signal = AbortSignal.any([deadline, AbortSignal.timeout(ASSET_READ_MS)]);
        const requested = known.get(origin);
        return get(
          origin,
          asset.path,
          signal,
          async (response) => {
            const reportedRun = runIDSchema.safeParse(response.headers.get("Tnl-Service-Run-Id"));
            if (response.status === 200 && reportedRun.success) identify(reportedRun.data);
            const bytes = await readAssetResponse(asset, response, signal);
            signal.throwIfAborted();
            const selected =
              origin === sharedHost && reportedRun.success
                ? [...known.values()].find((host) => host.runID === reportedRun.data)
                : requested;
            if (selected !== undefined && (origin === sharedHost || known.get(origin) === selected))
              selected.seenAt = Date.now();
            const headers = new Headers(siteHeaders(contentType(asset.path)));
            if (reportedRun.success) headers.set("X-Keepalive-Run", reportedRun.data);
            if (asset.path === "/index.html") {
              const path = observePath(
                response.headers,
                release.id,
                origin === sharedHost
                  ? reportedRun.success
                    ? reportedRun.data
                    : ""
                  : (selected?.runID ?? ""),
                crypto.randomUUID(),
              );
              headers.set(
                "Server-Timing",
                pagePathTiming(
                  path,
                  edgeColo(request),
                  reportedRun.success && reportedRun.data === selected?.runID
                    ? selected?.name
                    : undefined,
                  {
                    clientRTTMs: clientRTT(request),
                    ingressRTTMs: matchingIngressRTT(path, measurement),
                  },
                ),
              );
            }
            return new Response(bytes, { headers });
          },
          trace,
        );
      };
      let status: number | null = null;
      try {
        const response = await fromHost(request, sharedHost, retain, read, undefined, true, trace);
        status = response.status;
        response.headers.set("X-Keepalive-Request", requestID);
        return response;
      } finally {
        record?.({
          requestID,
          releaseID: release.id,
          startedAtUnixMS,
          rayID: edgeRayID(request),
          edgeColo: edgeColo(request),
          clientRTTMs: clientRTT(request),
          requestAborted: request.signal.aborted,
          path: asset.path,
          status,
          totalMs: performance.now() - started,
          attempts,
        });
      }
    },
    peers(request: Request, sharedHost = SHARED_HOST, retain?: Retain) {
      if (request.method !== "GET" || new URL(request.url).search !== "") {
        return new Response(null, { status: 404 });
      }
      const respond = (message: GossipMessage) =>
        Response.json(message, { headers: siteHeaders("application/json") });
      return fromHost(
        request,
        sharedHost,
        retain,
        async (origin, deadline) => {
          const message = await probe(origin, false, deadline);
          return message === undefined ? undefined : respond(message);
        },
        respond,
      );
    },
  };
}
