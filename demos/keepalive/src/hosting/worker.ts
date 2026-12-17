import "../validation.ts";
import { WASM_PATH, parseRelease, readJSON } from "../release.ts";
import { serveRelease } from "./serving.ts";
import { RequestActivity } from "./activity.ts";
import { CREDENTIALS_PATH, hostEvidence } from "../enrollment.ts";
import { REPLACE_BEFORE_MS, hostTarget, turnLength } from "../policy.ts";
import { hostCommand, type HostStart, type HostUpdate } from "./messages.ts";
import { peerServer, readPeers } from "../peers/http.ts";
import { startPublisher } from "./publish.ts";
import { chooseCertificate, describeCertificate } from "./certificate.ts";
import { request, requireStatus, retryOnce } from "../network.ts";
import {
  canceledBy,
  HostingFailure,
  hostingFailure,
  type FailureDiagnostic,
  type TurnEndReason,
} from "../diagnostics.ts";

const lifetime = new AbortController();
const { signal } = lifetime;
const emit = (update: HostUpdate) => globalThis.postMessage(update);
let started = false;
let requestedStop: { reason: TurnEndReason; at: number } | undefined;
const replacementJitter = Math.floor(Math.random() * 5_000);

globalThis.addEventListener("message", ({ data }: MessageEvent<unknown>) => {
  const message = hostCommand.safeParse(data);
  if (!message.success) {
    emit({
      type: "failed",
      diagnostic: hostingFailure("command", undefined, "invalid").diagnostic,
    });
    return;
  }
  if (message.data.type === "stop") {
    requestedStop ??= { reason: "stopped", at: Date.now() };
    lifetime.abort();
  } else if (!started) {
    started = true;
    void host(message.data);
  }
});

async function host(command: HostStart) {
  let running: Awaited<ReturnType<typeof startPublisher>> | undefined;
  let peers: ReturnType<typeof peerServer> | undefined;
  let failure: HostingFailure | undefined;
  const cleanup: FailureDiagnostic[] = [];
  let reason: TurnEndReason = "stopped";
  let stage: FailureDiagnostic["stage"] = "release";
  let endsAt = Infinity;
  let stopTimer: ReturnType<typeof setTimeout> | undefined;
  let activityTimer: ReturnType<typeof setInterval> | undefined;
  let checkingCertificate = false;
  const background = new Set<Promise<unknown>>();
  function own(work: Promise<unknown>) {
    background.add(work);
    void work.then(
      () => background.delete(work),
      () => background.delete(work),
    );
  }
  const requestID = command.requestID;
  const activity = new RequestActivity();
  function endTurn(why: TurnEndReason = "expired") {
    if (signal.aborted) return;
    reason = why;
    requestedStop = { reason: why, at: Date.now() };
    lifetime.abort();
  }
  signal.addEventListener(
    "abort",
    () =>
      emit({
        type: "retiring",
        ...(running === undefined ? {} : { runID: running.host.runID }),
        requestedAt: requestedStop?.at ?? Date.now(),
        reason: requestedStop?.reason ?? "failure",
      }),
    { once: true },
  );
  try {
    const release = await parseRelease(command.release);
    const wasm = command.files.get(WASM_PATH);
    if (wasm === undefined) throw new Error("The copy is missing the hosting code.");
    useLocalWasm(wasm, command.pageOrigin);

    const serve = serveRelease(release, command.files);
    const allowedOrigins = [
      command.pageOrigin,
      command.config.siteOrigin,
      `https://${command.config.startHost}`,
    ];
    peers = peerServer(
      release.id,
      allowedOrigins,
      async (request) => {
        // the publisher fences admission. an accepted request can reach this
        // callback after turn shutdown starts and still has its own deadline.
        if (Date.now() >= endsAt) endTurn();
        request.signal.throwIfAborted();
        const response = await serve(request);
        if (running !== undefined && response.ok)
          response.headers.set("X-Keepalive-Run", running.host.runID);
        if (endsAt !== Infinity) activity.record(response, Date.now());
        return response;
      },
      signal,
      async (request) => {
        request.throwIfAborted();
        return running?.exportCertificate();
      },
      (runID, cause) =>
        emit({
          type: "peer_diagnostic",
          runID,
          diagnostic: hostingFailure("confirmation", cause).diagnostic,
        }),
      (runID, diagnostic) => emit({ type: "admission_diagnostic", runID, diagnostic }),
    );
    const supplied = chooseCertificate(command.inherited, command.bootstrap, Date.now());
    let renewal = false;
    stage = "publisher_start";
    running = await startPublisher(
      command.config,
      async (registration, signal) => {
        if (!renewal) stage = "enrollment";
        try {
          // a lost response can be retried with the same invitation and key.
          // a refusal must never turn a renewal back into a new admission.
          const body = JSON.stringify({
            releaseID: release.id,
            registration,
            renewal,
            requestID,
            bootstrap: command.bootstrap,
            inviter: command.firstHostToContact?.origin,
          });
          const evidence = await retryOnce(signal, async () => {
            const response = await request(new URL(CREDENTIALS_PATH, command.pageOrigin), {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body,
              signal,
            });
            return hostEvidence.parse(
              await readJSON(await requireStatus(response), 16_384, signal),
            );
          });
          if (!renewal) stage = "publisher_start";
          renewal = true;
          return JSON.stringify(evidence);
        } catch (cause) {
          throw hostingFailure("enrollment", cause);
        }
      },
      peers.fetch,
      signal,
      supplied === undefined
        ? undefined
        : async (operation) => {
            const installed = running === undefined ? supplied : await running.exportCertificate();
            const report = await describeCertificate(installed);
            return ((await peers?.newerCertificate(report, operation)) ?? installed).certificate;
          },
      (diagnostic) =>
        emit({
          type: "publisher_diagnostic",
          diagnostic: JSON.stringify(diagnostic),
          ...(requestedStop === undefined ? {} : { stopIntent: requestedStop }),
        }),
    );
    const { host } = running;
    emit({ type: "published", host });
    stage = "certificate";
    const certificate = await describeCertificate(await running.exportCertificate());
    const since = Date.now();
    if (since >= command.startupEndsAt)
      throw hostingFailure(
        "startup",
        new DOMException("The hosting invitation expired.", "TimeoutError"),
        "startup_deadline",
      );
    const duration = turnLength(command.bootstrap);
    endsAt = since + duration;
    stopTimer = setTimeout(() => endTurn(), duration);
    const departing = () => Date.now() >= endsAt - REPLACE_BEFORE_MS + replacementJitter;
    const reportActivity = () => {
      if (!signal.aborted) emit({ type: "activity", ...activity.snapshot(Date.now()) });
    };
    const discoveryDelay = () => 27_000 + Math.random() * 6_000;
    let nextDiscovery = since + discoveryDelay();
    stage = "confirmation";
    await peers.start(
      host,
      since,
      command.firstHostToContact,
      command.invitation,
      (gossip) => {
        const now = Date.now();
        if (now >= endsAt) return endTurn();
        const hosts = gossip.hosts(now);
        if (now >= nextDiscovery) {
          nextDiscovery = now + discoveryDelay();
          own(
            readPeers(command.pageOrigin, release.id, signal)
              .then((report) => {
                if (!signal.aborted && report !== undefined) gossip.receive(report, Date.now());
              })
              .catch(() => {}),
          );
          if (!checkingCertificate && running !== undefined) {
            checkingCertificate = true;
            own(
              running
                .exportCertificate()
                .then(describeCertificate)
                .then((installed) => {
                  if (!signal.aborted) peers?.advertiseCertificate(installed);
                })
                .catch(() => {})
                .finally(() => {
                  checkingCertificate = false;
                }),
            );
          }
        }
        const tabs = gossip.tabSnapshot(now);
        if (
          departing() &&
          !peers?.pendingHandoff &&
          (peers?.replacementReady || gossip.canRetire(now, hostTarget(tabs.total), hosts))
        ) {
          endTurn(peers?.replacementReady ? "replacement" : "surplus");
          return;
        }
        emit({
          type: "hosting",
          since,
          endsAt,
          hosts: hosts.length + 1,
          saturated: gossip.saturated(now),
          startedAt: gossip.startedAt,
          origin: host.origin,
          runID: host.runID,
          tabs: tabs.total,
          localTabs: tabs.local,
        });
      },
      departing,
      {
        name: command.name,
        certificate,
        endsAt,
        ...(command.invitation && command.firstHostToContact
          ? { copyFrom: command.firstHostToContact.runID }
          : {}),
      },
    );
    reportActivity();
    activityTimer = setInterval(reportActivity, 1_000);
    stage = "serving";
    await running.wait();
    if (!signal.aborted) failure = hostingFailure(stage, undefined, "publisher_ended");
  } catch (cause) {
    if (!canceledBy(cause, signal))
      failure = cause instanceof HostingFailure ? cause : hostingFailure(stage, cause);
  } finally {
    lifetime.abort();
    clearTimeout(stopTimer);
    clearInterval(activityTimer);
    await Promise.allSettled(background);
    try {
      // closing the publisher ends HTTP streams even after abrupt tab closure.
      await peers?.stop();
    } catch (cause) {
      cleanup.push(hostingFailure("peer_stop", cause, "cleanup").diagnostic);
    }
    try {
      await running?.close();
    } catch (cause) {
      cleanup.push(hostingFailure("publisher_close", cause, "cleanup").diagnostic);
    }
    const run = running === undefined ? {} : { runID: running.host.runID };
    emit(
      failure || cleanup.length
        ? {
            type: "failed",
            diagnostic: failure?.diagnostic ?? cleanup[0],
            cleanup,
            ...(requestedStop === undefined ? {} : { stopIntent: requestedStop }),
            requests: activity.count,
            ...run,
          }
        : {
            type: "stopped",
            expired: reason !== "stopped",
            reason,
            ...(requestedStop === undefined ? {} : { stopIntent: requestedStop }),
            requests: activity.count,
            ...run,
          },
    );
  }
}

function useLocalWasm(wasm: ArrayBuffer, pageOrigin: string) {
  const originalFetch = globalThis.fetch.bind(globalThis);
  const wasmURL = new URL(WASM_PATH, pageOrigin).href;
  // serve the SDK's lazy WASM fetch from the verified copy, not the network.
  globalThis.fetch = (input, init) => {
    if ((input instanceof URL ? input.href : input) === wasmURL) {
      init?.signal?.throwIfAborted();
      return Promise.resolve(
        new Response(wasm, { headers: { "Content-Type": "application/wasm" } }),
      );
    }
    return originalFetch(input, init);
  };
}
