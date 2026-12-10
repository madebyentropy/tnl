import assert from "node:assert/strict";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fleet } from "../src/fleet.ts";
import { parseRelease, readJSON } from "../src/release.ts";
import { sameRun, type Host } from "../src/peers/host.ts";
import { parseMessage } from "../src/peers/gossip.ts";
import { MAX_MESSAGE_BYTES } from "../src/peers/report.ts";
import { HEARTBEAT_MS } from "../src/peers/presence.ts";
import {
  publisherArrivals,
  publisherAudienceTarget,
  publisherWorkerUpdate,
  publisherWorkerJob,
} from "./publisher-campaign.ts";
import { PublisherAudience } from "./publisher-audience.ts";
import { probePresence } from "./presence-probe.ts";
import { probeHost } from "./measure.ts";
import { readerConnections, readerOpen } from "./reader-load.ts";
import { networkFailure } from "./connection-diagnostics.ts";
import { canceledBy } from "../src/diagnostics.ts";
import { requireStatus } from "../src/network.ts";
import { campaignPath, unknownCampaignPath } from "./campaign-path.ts";

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lifetime = new AbortController();
const stop = () => lifetime.abort();
input.once("close", stop);
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
const lines = input[Symbol.asyncIterator]();
const first = await lines.next();
assert(!first.done, "publisher worker needs its job");
const job = publisherWorkerJob.parse(JSON.parse(first.value));
const release = await parseRelease(job.release);
const assets = ["/index.html", "/app.js"].map((path) => {
  const asset = release.assets.find((asset) => asset.path === path);
  assert(asset, "reader asset missing from release");
  return asset;
});
const html = assets[0];
assert(html);
const deadline = setTimeout(stop, Math.max(0, job.endsAt - Date.now()));
let hosts: Host[] = [];
const audience = new PublisherAudience();
const emit = (event: string, fields: object = {}) =>
  process.stdout.write(
    JSON.stringify({ at: Date.now(), id: job.id, region: job.region, event, ...fields }) + "\n",
  );
process.stdout.on("error", stop);
function observedFetch(workload: "presence" | "verification"): typeof fetch {
  return async (input, init) => {
    let response: Response;
    try {
      response = await fetch(input, init);
    } catch (cause) {
      emit("traffic_path", { workload, status: null, path: unknownCampaignPath() });
      throw cause;
    }
    emit("traffic_path", {
      workload,
      status: response.status,
      path: campaignPath(response.headers),
    });
    return response;
  };
}
const presenceFetch = observedFetch("presence");
const verificationFetch = observedFetch("verification");
const updates = (async () => {
  for (let line = await lines.next(); !line.done; line = await lines.next()) {
    const update = publisherWorkerUpdate.parse(JSON.parse(line.value));
    hosts = update.hosts;
    for (const runID of update.closed) audience.retired(runID);
  }
})().catch((cause: unknown) => {
  emit("worker_failed", { stage: "host_updates", causes: networkFailure(cause) });
  stop();
});

// independent agents keep readers out of publisher-copy and presence queues.
const connections = readerConnections(true, Math.max(1, Math.ceil(job.readerRate * 6)));
const totals = { scheduled: 0, successful: 0, failed: 0, canceled: 0, skipped: 0 };
const presence = { successful: 0, failed: 0, skipped: 0 };
const readers = publisherArrivals(
  job.readerRate,
  job.startAt,
  lifetime.signal,
  async (slot, due) => {
    totals.scheduled++;
    const began = performance.now();
    try {
      const result = await readerOpen(
        connections,
        new URL(`https://${fleet.site}`),
        assets,
        lifetime.signal,
        (sample) => emit("reader_transfer", { slot, ...sample }),
      );
      totals[result.ok ? "successful" : result.reason === "canceled" ? "canceled" : "failed"]++;
      emit("reader_arrival", { slot, due, ms: performance.now() - began, result });
    } catch (cause) {
      totals.failed++;
      emit("reader_arrival", {
        slot,
        due,
        ms: performance.now() - began,
        result: { ok: false, reason: "reader.owner", causes: networkFailure(cause) },
      });
    }
  },
  (count) => {
    totals.scheduled += count;
    totals.skipped += count;
    emit("reader_skipped", { count, reason: "generator_late" });
  },
);
const leases = publisherArrivals(
  // one round-robin pass every two minutes; disabled tabs wait for the next
  // pass. missed ticks stay missed, and failures get no immediate retry.
  (Math.max(1, job.audience) * 1_000) / HEARTBEAT_MS,
  job.startAt,
  lifetime.signal,
  async (slot) => {
    if (job.audience === 0) return;
    const now = Date.now();
    const target = publisherAudienceTarget(
      job.audience,
      now - job.startAt,
      job.audienceRampSeconds,
    );
    audience.setTarget(target);
    const lease = audience.next(hosts, slot % job.audience, now);
    if (!lease) {
      if (slot % job.audience < target) presence.skipped++;
      return;
    }
    const result = await probePresence(
      lease.host,
      lease.tab,
      release.id,
      `https://${fleet.site}`,
      AbortSignal.any([lifetime.signal, AbortSignal.timeout(6_000)]),
      presenceFetch,
    );
    presence[result.ok ? "successful" : "failed"]++;
    if (result.ok) audience.accepted(lease, Date.now());
    else {
      audience.failed(lease);
      emit("presence_failed", { result });
    }
  },
  (count) => {
    presence.skipped += count;
  },
);
const verification = (async () => {
  let previous = -1;
  while (!lifetime.signal.aborted) {
    const round = Math.max(previous + 1, Math.ceil((Date.now() - job.startAt) / 20_000));
    previous = round;
    await delay(Math.max(0, job.startAt + round * 20_000 - Date.now()), undefined, {
      signal: lifetime.signal,
    }).catch(() => {});
    if (lifetime.signal.aborted) break;
    const snapshot = hosts;
    const checked = await Promise.all(
      snapshot.map(async (host) => {
        const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(6_000)]);
        let stage = "asset";
        let status: number | null = null;
        try {
          const result = await probeHost(host, html, signal, verificationFetch);
          if (!result.ok) {
            emit("verification_failed", { runID: host.runID, ...result.observation });
            return { host, ok: false };
          }
          stage = "peer_response";
          const response = await verificationFetch(`${host.origin}/__keepalive/peers`, { signal });
          status = response.status;
          await requireStatus(response);
          stage = "peer_body";
          const message = parseMessage(
            await readJSON(response, MAX_MESSAGE_BYTES, signal),
            release.id,
            Date.now(),
            fleet.parent,
          );
          const reason =
            response.status !== 200
              ? "status"
              : !message
                ? "invalid_report"
                : !sameRun(message.from, host)
                  ? "wrong_run"
                  : message.from.certificate?.fingerprint !== job.certificateFingerprint
                    ? "certificate"
                    : "verified";
          if (reason !== "verified")
            emit("verification_failed", {
              runID: host.runID,
              expectedRunID: host.runID,
              expectedRunNumber: host.runNumber,
              observedRunID: message?.from.runID ?? null,
              stage: "peer_report",
              status,
              reason,
            });
          return { host, ok: reason === "verified" };
        } catch (cause) {
          emit("verification_failed", {
            runID: host.runID,
            expectedRunID: host.runID,
            expectedRunNumber: host.runNumber,
            stage,
            status,
            reason: canceledBy(cause, signal)
              ? lifetime.signal.aborted
                ? "canceled"
                : "deadline"
              : status !== null && status !== 200
                ? "status"
                : "peer_failure",
            causes: networkFailure(cause),
          });
          return { host, ok: false };
        }
      }),
    );
    emit("verified", {
      round,
      participants: snapshot.length,
      verified: checked.filter((entry) => entry.ok).map((entry) => entry.host),
    });
    emit("audience", { ...audience.snapshot(hosts, Date.now()), presence });
  }
})();
const work = [readers, leases, verification];
for (const task of work)
  void task.catch((cause: unknown) => {
    emit("worker_failed", { stage: "workload", causes: networkFailure(cause) });
    stop();
  });
try {
  await Promise.all(work);
} finally {
  stop();
  await Promise.allSettled(work);
  connections.close();
  clearTimeout(deadline);
  emit("end", { totals, presence });
  input.close();
  await updates;
  process.off("SIGINT", stop);
  process.off("SIGTERM", stop);
}
