import assert from "node:assert/strict";
import {
  control,
  type DeploymentPublisher,
  listPublishers,
  revokePublisher,
} from "@madebyentropy/tnl/control";
import { appendFileSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";
import playwright, {
  type Browser,
  type BrowserContext,
  type Page,
  type Response,
} from "playwright";
import * as z from "zod/mini";
import { fleet } from "../src/fleet.ts";
import { hostOrigin, parseHost, sameRun, type Host } from "../src/peers/host.ts";
import { parseMessage } from "../src/peers/gossip.ts";
import { MAX_MESSAGE_BYTES } from "../src/peers/report.ts";
import { noReachableHost } from "../src/network.ts";
import { parseRelease, readJSON } from "../src/release.ts";
import { loadWorkerSchema, type LoadWorker } from "../tests/campaign.ts";
import { campaignProgram, startCampaignProgram } from "./campaign-process.ts";
import { networkFailure } from "../tests/connection-diagnostics.ts";
import { readTurn, stopTurn, turnDiagnostic } from "../tests/browser-samples.ts";
import {
  captureCampaignDiagnostics,
  campaignTurnEvidence,
  volunteerReadiness,
} from "../tests/campaign-diagnostics.ts";
import { distribution, probeHost } from "../tests/measure.ts";
import { browserBuildFailure, verifyBrowserBuild } from "../tests/browser-build.ts";
import {
  captureCampaignPath,
  campaignPathSchema,
  campaignPathTotals,
  unknownCampaignPath,
} from "../tests/campaign-path.ts";
import {
  publisherCampaignConfig,
  retirePublisherSlot,
  publisherRoundRobin,
  publisherStartPacer,
  publisherWorkerPlan,
  publisherWorkerPlanFailure,
  publisherWorkerRound,
} from "../tests/publisher-campaign.ts";

const { values } = parseArgs({
  options: {
    config: { type: "string" },
    manifest: { type: "string" },
    report: { type: "string" },
  },
});
assert(
  values.config && values.manifest && values.report,
  "pass --config, --manifest, and --report",
);
assert.equal(process.env.APPROVE_PRODUCTION_CAMPAIGN, "1");
assert(process.env.KEEPALIVE_LOAD_WORKERS, "run inside the regional worker owner");
const config = publisherCampaignConfig.parse(JSON.parse(readFileSync(values.config, "utf8")));
const release = await parseRelease(JSON.parse(readFileSync(values.manifest, "utf8")));
try {
  await verifyBrowserBuild(
    release,
    config.browserBuild,
    `https://${fleet.start}`,
    AbortSignal.timeout(30_000),
  );
} catch (cause) {
  process.stderr.write(JSON.stringify(browserBuildFailure(cause)) + "\n");
  process.exit(1);
}
const workers = z
  .array(loadWorkerSchema)
  .parse(JSON.parse(readFileSync(process.env.KEEPALIVE_LOAD_WORKERS, "utf8")));
assert(workers.length && workers.every((worker) => worker.role === "browser" && worker.endpoint));
assert.equal(new Set(workers.map((worker) => worker.id)).size, workers.length);
let workerPlan: ReturnType<typeof publisherWorkerPlan>;
try {
  workerPlan = publisherWorkerPlan(config.publishers, workers, config.audience);
} catch (cause) {
  process.stderr.write(JSON.stringify(publisherWorkerPlanFailure(cause)) + "\n");
  process.exit(1);
}
const report = values.report;
writeFileSync(report, "", { flag: "wx", mode: 0o600 });
const journal = `${report}.cleanup.json`;
const emit = (event: string, fields: object = {}) =>
  appendFileSync(report, JSON.stringify({ at: Date.now(), event, ...fields }) + "\n");
const lifetime = new AbortController();
let forceCleanup: ReturnType<typeof setTimeout> | undefined;
let cleanupEndsAt = 0;
let cleanupStage = "workers";
let reason = "deadline";
const stop = (why: string) => {
  if (!lifetime.signal.aborted) {
    reason = why;
    cleanupEndsAt = Date.now() + 80_000;
    forceCleanup = setTimeout(() => {
      emit("cleanup_failed", { reason: "cleanup_deadline", stage: cleanupStage, journal });
      process.exit(1);
    }, 80_000);
    lifetime.abort();
  }
};
const interrupt = () => stop("interrupted");
process.once("SIGINT", interrupt);
process.once("SIGTERM", interrupt);
const endsAt = Date.now() + config.minutes * 60_000;
const deadline = setTimeout(() => stop("deadline"), endsAt - Date.now());
const startIntervalSeconds = config.startIntervalSeconds ?? 3;
const paceStart = publisherStartPacer(startIntervalSeconds * 1_000);
// browser volunteers own individual identities, not integration leases. keep
// the controller's management access local and reread it for long campaigns.
const deploymentPath = { project_key: config.projectKey, deployment: config.deploymentID };
const query = { team_id: config.teamID };
const management = (signal: AbortSignal) => {
  const auth = readFileSync(config.controlTokenFile, "utf8").trim();
  assert(auth && !/\s/.test(auth), "expected one control access token");
  return {
    client: control({ baseUrl: config.controlURL, auth }),
    signal: AbortSignal.any([signal, AbortSignal.timeout(20_000)]),
    cache: "no-store" as const,
    redirect: "manual" as const,
  };
};
const object = z.record(z.string(), z.unknown());
async function inventory(signal: AbortSignal) {
  const publishers: DeploymentPublisher[] = [];
  const cursors = new Set<string>();
  let after: string | undefined;
  do {
    const result = await listPublishers({
      ...management(signal),
      path: deploymentPath,
      query: { ...query, limit: 100, ...(after ? { after } : {}) },
    });
    assert(result.response?.status === 200 && result.data, "cannot list browser publishers");
    for (const publisher of result.data.publishers) {
      assert(
        publisher.team_id === config.teamID &&
          publisher.project_key === config.projectKey &&
          publisher.deployment_id === config.deploymentID &&
          /^pub_[A-Za-z0-9]+$/.test(publisher.publisher_identity_id),
        "publisher outside the campaign scope",
      );
      publishers.push(publisher);
    }
    after = result.data.next_cursor;
    if (after !== undefined) {
      assert(after && !cursors.has(after), "invalid publisher inventory cursor");
      cursors.add(after);
    }
  } while (after);
  return publishers;
}
type Slot = {
  id: number;
  worker?: LoadWorker;
  context?: BrowserContext;
  page?: Page;
  host?: Host;
  startupVerified: boolean;
  retiringRunID?: string;
  runs: Set<string>;
  closing?: Promise<void>;
};
const slots: Slot[] = [];
const browsers: Browser[] = [];
const sessions: ReturnType<typeof startWorker>[] = [];
const runs = new Map<string, string>();
const closed = new Set<string>();
const identities = new Set<string>();
const enrolled = new Set<string>();
const captures = new Set<Promise<void>>();
const failures: unknown[] = [];
let before: DeploymentPublisher[] = [];
let existing = new Set<string>();
let seed: Slot | undefined;
let seedStopped = false;
let peak = 0;
let peakStartup = 0;
let goalAt: number | undefined;
let lastRound = -1;
const rounds = new Map<number, Map<string, Host[]>>();
const readerTotals = { scheduled: 0, successful: 0, failed: 0, canceled: 0, skipped: 0 };
const readerLatencies: number[] = [];
const readerRegions = new Map<string, number>();
const routing = campaignPathTotals();
const seedRouting = campaignPathTotals();
const seedDirectory = statSync(config.seedProfile);
function closeSlot(slot: Slot) {
  slot.closing ??= (async () => {
    if (slot.page && !slot.page.isClosed()) {
      try {
        if (await slot.page.getByRole("button", { name: "stop", exact: true }).isVisible())
          await stopTurn(slot.page);
      } catch (cause) {
        emit("turn_stop_failed", { slot: slot.id, causes: networkFailure(cause) });
      }
    }
    await slot.context?.close();
  })();
  return slot.closing;
}
const cancel = () => {
  for (const slot of [...slots, ...(seed ? [seed] : [])])
    void closeSlot(slot).catch((cause: unknown) => failures.push(cause));
  for (const session of sessions) session.close();
};
lifetime.signal.addEventListener("abort", cancel, { once: true });
const own = () => {
  // this credential file is private recovery state, separate from the report.
  writeFileSync(
    `${journal}.next`,
    JSON.stringify({
      controlURL: config.controlURL,
      serviceID: config.serviceID,
      runs: Object.fromEntries(runs),
      identities: [...identities],
    }),
    { mode: 0o600 },
  );
  renameSync(`${journal}.next`, journal);
};
const cleanupPhase = (stage: string) => {
  cleanupStage = stage;
  emit("cleanup_phase", { stage, runs: runs.size, identities: identities.size });
};
const hosts = (worker: LoadWorker) =>
  slots.flatMap((slot) => (slot.worker?.id === worker.id && slot.host ? [slot.host] : []));
const announce = () => {
  for (const session of sessions) session.update(hosts(session.worker));
};
async function capture(slot: Slot, response: Response) {
  const url = new URL(response.url());
  if (hostOrigin(url.origin)) {
    // the response event has these headers already; no browser RPC during turnover.
    const observed = captureCampaignPath(() => new Headers(response.headers()));
    const { path } = observed;
    (slot.worker ? routing : seedRouting).record("publisher", path);
    emit("traffic_path", { workload: "publisher", region: slot.worker?.region ?? "seed", path });
    if (observed.failure)
      emit("path_observation_failed", {
        slot: slot.id,
        region: slot.worker?.region ?? "seed",
        code: observed.failure.code,
        classification: observed.failure.classification,
        retryable: observed.failure.retryable,
        causes: networkFailure(observed.failure),
      });
  }
  if (url.origin !== new URL(config.controlURL).origin || response.request().method() !== "POST")
    return;
  if (!response.ok()) {
    emit("control_response", { slot: slot.id, status: response.status() });
    return;
  }
  if (url.pathname === "/v1/publisher/deployments/enroll") {
    const reply = object.parse(await response.json());
    const id = z
      .string()
      .check(z.regex(/^pub_[A-Za-z0-9]+$/))
      .parse(reply.publisher_identity_id ?? object.parse(reply.member).publisher_identity_id);
    if (!existing.has(id)) {
      identities.add(id);
      enrolled.add(id);
      own();
      emit("identity", { slot: slot.id, publisherID: id });
    }
  }
  if (url.pathname === `/v1/services/${config.serviceID}/runs`) {
    const reply = z
      .object({
        service_id: z.literal(config.serviceID),
        service_run_id: z.string().check(z.regex(/^srun_[A-Za-z0-9]+$/)),
        run_token: z.string().check(z.regex(/^[A-Za-z0-9_-]{43}$/)),
      })
      .parse(await response.json());
    runs.set(reply.service_run_id, reply.run_token);
    slot.runs.add(reply.service_run_id);
    own();
    emit("run_created", { slot: slot.id, runID: reply.service_run_id });
  }
}
async function attach(slot: Slot, context: BrowserContext) {
  slot.context = context;
  if (lifetime.signal.aborted) await context.close();
  lifetime.signal.throwIfAborted();
  context.on("response", (response) => {
    const work = capture(slot, response)
      .catch((cause: unknown) => {
        failures.push(cause);
        emit("owner_failed", { stage: "resource_capture", causes: networkFailure(cause) });
        stop("owner_failed");
      })
      .finally(() => captures.delete(work));
    captures.add(work);
  });
  await context.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const allowed =
      [config.controlURL, `https://${fleet.site}`, `https://${fleet.start}`].includes(url.origin) ||
      hostOrigin(url.origin, fleet.parent);
    if (url.pathname.includes("/certificate-issuances") || !allowed) {
      emit("request_blocked", {
        slot: slot.id,
        reason: url.pathname.includes("/certificate-issuances") ? "managed_issuance" : "origin",
      });
      stop("request_blocked");
      await route.abort();
    } else {
      // Chrome sends the request from its own region. no fetch/body proxy.
      await route.continue();
    }
  });
}
async function closeRun(id: string, signal: AbortSignal) {
  const token = runs.get(id);
  if (!token) return;
  const response = await fetch(`${config.controlURL}/v1/services/${config.serviceID}/runs/${id}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
  });
  await response.body?.cancel();
  assert.equal(response.status, 204, "owned run did not close");
  runs.delete(id);
  closed.add(id);
  own();
  emit("run_closed", { runID: id });
  for (const session of sessions) session.update(hosts(session.worker), [id]);
}
async function turn(slot: Slot, bootstrap = false) {
  assert(slot.context);
  delete slot.retiringRunID;
  let stage = "navigation";
  try {
    slot.page = await slot.context.newPage();
    const page = slot.page;
    await captureCampaignDiagnostics(page, (message) => {
      try {
        emit(message.type, { slot: slot.id, region: slot.worker?.region ?? "seed", ...message });
      } catch (cause) {
        failures.push(cause);
        stop("diagnostic_capture_failed");
        return;
      }
      if (message.type === "retiring" && retirePublisherSlot(slot, message.runID)) announce();
    });
    const response = await page.goto(`https://${bootstrap ? fleet.start : fleet.site}`, {
      timeout: 20_000,
    });
    assert.equal(response?.status(), 200);
    stage = "volunteer";
    await page
      .getByRole("button", {
        name: bootstrap ? "start hosting" : "i'll keep it alive",
        exact: true,
      })
      .click({ timeout: 10_000 });
    stage = "invitation_or_startup";
    emit("waiting", { slot: slot.id, region: slot.worker?.region ?? "seed" });
    await page.waitForFunction(
      () =>
        performance.getEntriesByName("keepalive published").length > 0 ||
        performance.getEntriesByName("keepalive ended").length > 0,
      undefined,
      { timeout: 0 },
    );
    const result = await page.evaluate(readTurn);
    const host = parseHost(result.published, fleet.parent);
    assert(host && result.endedAt === null, "browser turn ended before publication");
    assert(host.runID !== slot.retiringRunID, "browser run retired before probe selection");
    assert.equal(host.publisherID === config.seedPublisherID, bootstrap);
    slot.host = host;
    stage = "hosting";
    emit("published", { slot: slot.id, region: slot.worker?.region ?? "seed", host });
    announce();
    if (bootstrap) return;
    await page.waitForFunction(
      () => performance.getEntriesByName("keepalive ended").length > 0,
      undefined,
      { timeout: 0 },
    );
    const {
      published: _published,
      diagnostic,
      invitation,
      publisherDiagnostic,
      ...times
    } = await page.evaluate(readTurn);
    emit("turn_ended", {
      slot: slot.id,
      runID: host.runID,
      ...times,
      ...campaignTurnEvidence({ invitation, publisherDiagnostic }),
      diagnostic: turnDiagnostic(diagnostic),
    });
  } catch (cause) {
    if (!lifetime.signal.aborted) {
      const local = await slot.page?.evaluate(readTurn).catch(() => undefined);
      const {
        published: _published,
        diagnostic,
        invitation,
        publisherDiagnostic,
        ...times
      } = local ?? {};
      const expected = parseHost(_published, fleet.parent);
      emit("turn_failed", {
        slot: slot.id,
        stage,
        causes: networkFailure(cause),
        expectedRunID: expected?.runID,
        expectedRunNumber: expected?.runNumber,
        ...times,
        ...campaignTurnEvidence({ invitation, publisherDiagnostic }),
        ...(stage !== "volunteer"
          ? {}
          : {
              readiness: await slot.page
                ?.evaluate(volunteerReadiness)
                .catch(() => ({ unavailable: true })),
            }),
        diagnostic: turnDiagnostic(diagnostic),
      });
    }
    if (bootstrap) throw cause;
  } finally {
    if (!bootstrap) {
      delete slot.host;
      slot.startupVerified = false;
      announce();
      if (!lifetime.signal.aborted) await slot.page?.close().catch(() => {});
      await Promise.allSettled(captures);
      for (const id of slot.runs) {
        if (!lifetime.signal.aborted)
          await closeRun(id, lifetime.signal).catch((cause: unknown) =>
            emit("run_close_retry_at_cleanup", { runID: id, causes: networkFailure(cause) }),
          );
      }
      slot.runs.clear();
    }
  }
}
async function keepPublishing(slot: Slot) {
  while (!lifetime.signal.aborted) {
    await paceStart(lifetime.signal).catch((cause: unknown) => {
      if (!lifetime.signal.aborted) throw cause;
    });
    if (lifetime.signal.aborted) break;
    emit("starting", { slot: slot.id, region: slot.worker?.region });
    await turn(slot);
  }
}
function checkRound(worker: LoadWorker, value: unknown) {
  const result = publisherWorkerRound.parse(value);
  const round = rounds.get(result.round) ?? new Map<string, Host[]>();
  round.set(worker.id, result.verified);
  rounds.set(result.round, round);
  for (const number of rounds.keys()) if (number < result.round - 1) rounds.delete(number);
  for (const host of result.verified) {
    const slot = slots.find(
      (slot) => slot.worker?.id === worker.id && slot.host && sameRun(slot.host, host),
    );
    if (slot) slot.startupVerified = true;
  }
  peakStartup = Math.max(
    peakStartup,
    slots.filter((slot) => slot.startupVerified && slot.host).length,
  );
  if (round.size !== workers.length) return;
  const verified = slots.filter((slot) => {
    const host = slot.host;
    return host && slot.worker && round.get(slot.worker.id)?.some((other) => sameRun(other, host));
  });
  peak = Math.max(peak, verified.length);
  emit("verified", {
    round: result.round,
    startupVerified: slots.filter((slot) => slot.startupVerified && slot.host).length,
    independentlyVerified: verified.length,
    regions: { "us-west-1": verified.length },
    routing: routing.snapshot(),
    seedRouting: seedRouting.snapshot(),
  });
  if (verified.length >= 3 && seed?.context && !seedStopped) {
    seedStopped = true;
    void closeSlot(seed).catch((cause: unknown) => {
      failures.push(cause);
      stop("seed_close_failed");
    });
  }
  if (verified.length === config.publishers) {
    if (result.round !== lastRound + 1) goalAt = undefined;
    goalAt ??= Date.now();
    if (Date.now() - goalAt >= config.holdMinutes * 60_000) stop("complete");
  } else goalAt = undefined;
  lastRound = result.round;
  rounds.delete(result.round);
}
function startWorker(worker: LoadWorker, code: string, index: number, startAt: number) {
  const allocation = workerPlan.allocations[index];
  assert(allocation);
  const child = startCampaignProgram(worker, code);
  child.stderr.pipe(process.stderr);
  child.stdin.on("error", () => {
    if (!lifetime.signal.aborted) stop("worker_disconnected");
  });
  const output = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const observed = (async () => {
    for await (const line of output) {
      const row = object.parse(JSON.parse(line));
      assert.equal(row.id, worker.id);
      assert.equal(row.region, worker.region);
      emit("worker", row);
      if (row.event === "reader_transfer") {
        const path = campaignPathSchema.safeParse(row.route);
        routing.record("reader", path.success ? path.data : unknownCampaignPath());
      }
      if (row.event === "traffic_path") {
        const workload = z.enum(["presence", "verification"]).parse(row.workload);
        const path = campaignPathSchema.safeParse(row.path);
        routing.record(workload, path.success ? path.data : unknownCampaignPath());
      }
      if (row.event === "reader_arrival") {
        const sample = z
          .object({ ms: z.number(), result: z.object({ ok: z.boolean(), reason: z.string() }) })
          .parse(row);
        readerTotals.scheduled++;
        readerTotals[
          sample.result.ok
            ? "successful"
            : sample.result.reason === "canceled"
              ? "canceled"
              : "failed"
        ]++;
        readerRegions.set(worker.region, (readerRegions.get(worker.region) ?? 0) + 1);
        if (sample.result.ok) readerLatencies.push(sample.ms);
      }
      if (row.event === "reader_skipped") {
        const count = z.int().check(z.nonnegative()).parse(row.count);
        readerTotals.scheduled += count;
        readerTotals.skipped += count;
      }
      if (row.event === "verified") checkRound(worker, row);
      if (row.event === "worker_failed") stop("worker_failed");
    }
  })();
  const joined = new Promise<void>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => {
      void observed.then(() => {
        if (code !== 0 || signal) reject(new Error("publisher worker did not join"));
        else resolve();
      }, reject);
      if (!lifetime.signal.aborted) stop("worker_disconnected");
    });
  });
  void observed.catch(() => stop("worker_report_failed"));
  void joined.catch(() => stop("worker_failed"));
  child.stdin.write(
    JSON.stringify({
      id: worker.id,
      region: worker.region,
      release,
      readerRate: config.readerRate * allocation.readerShare,
      audience: allocation.audience,
      audienceRampSeconds: config.audienceRampSeconds ?? 600,
      startAt: startAt + (index * 1_000) / config.readerRate,
      endsAt,
      certificateFingerprint: config.certificateFingerprint,
    }) + "\n",
  );
  return {
    worker,
    joined,
    update: (current: Host[], retired: string[] = []) => {
      if (!child.stdin.destroyed && !child.stdin.writableEnded)
        child.stdin.write(JSON.stringify({ hosts: current, closed: retired }) + "\n");
    },
    close: () => child.stdin.end(),
  };
}
const work: Promise<void>[] = [];
emit("start", {
  publishers: config.publishers,
  audience: workerPlan.allocations.reduce((total, allocation) => total + allocation.audience, 0),
  workerAllocations: workers.map((worker, index) => ({
    id: worker.id,
    region: worker.region,
    declaredCapacity: worker.capacity,
    ...workerPlan.allocations[index],
  })),
  readerRate: config.readerRate,
  readerDeadlineSeconds: 6,
  minutes: config.minutes,
  holdMinutes: config.holdMinutes,
  startIntervalSeconds,
  audienceRampSeconds: config.audienceRampSeconds ?? 600,
  endsAt,
  release: release.id,
});
try {
  before = await inventory(lifetime.signal);
  existing = new Set(before.map((publisher) => publisher.publisher_identity_id));
  assert(
    before.some((p) => p.publisher_identity_id === config.seedPublisherID && !p.revoked_at),
    "missing or revoked seed publisher",
  );
  const response = await fetch(`https://${fleet.site}/__keepalive/peers`, {
    signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(10_000)]),
  });
  assert(noReachableHost(response), "publisher campaign needs an empty demo fleet");
  await response.body?.cancel();
  const currentRelease = await fetch(`https://${fleet.start}/__keepalive/release`, {
    signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(10_000)]),
  });
  assert.equal((await parseRelease(await currentRelease.json())).id, release.id);
  seed = { id: -1, runs: new Set(), startupVerified: false };
  await attach(
    seed,
    await playwright.chromium.launchPersistentContext(config.seedProfile, {
      channel: "chrome",
      headless: true,
      serviceWorkers: "block",
    }),
  );
  await turn(seed, true);
  assert(seed.host);
  const seedReport = await fetch(`${seed.host.origin}/__keepalive/peers`, {
    signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(10_000)]),
  });
  const message = parseMessage(
    await readJSON(seedReport, MAX_MESSAGE_BYTES, lifetime.signal),
    release.id,
    Date.now(),
    fleet.parent,
  );
  assert(message && sameRun(message.from, seed.host));
  assert.equal(message.from.certificate?.fingerprint, config.certificateFingerprint);
  const html = release.assets.find((asset) => asset.path === "/index.html");
  assert(html);
  const seedProbe = await probeHost(seed.host, html, lifetime.signal);
  if (!seedProbe.ok) {
    emit("seed_probe_failed", seedProbe.observation);
    throw seedProbe.failure;
  }
  for (const [workerIndex, worker] of workers.entries()) {
    lifetime.signal.throwIfAborted();
    assert(worker.endpoint);
    const browser = await playwright.chromium.connect(worker.endpoint, { timeout: 20_000 });
    assert.equal(browser.contexts().length, 0, "worker browser already has an owner");
    browsers.push(browser);
    const allocation = workerPlan.allocations[workerIndex];
    assert(allocation);
    for (let index = 0; index < allocation.slots; index++) {
      const slot: Slot = { id: slots.length, worker, runs: new Set(), startupVerified: false };
      slots.push(slot);
      await attach(slot, await browser.newContext({ serviceWorkers: "block" }));
    }
  }
  const code = await campaignProgram(new URL("../tests/publisher-load-worker.ts", import.meta.url));
  const startAt = Date.now() + 5_000;
  for (const [index, worker] of workers.entries())
    sessions.push(startWorker(worker, code, index, startAt));
  if (lifetime.signal.aborted) cancel();
  const startingSlots = publisherRoundRobin(
    workers.map((worker) => slots.filter((slot) => slot.worker?.id === worker.id)),
  );
  for (const slot of startingSlots) work.push(keepPublishing(slot));
  await Promise.all(work);
} catch (cause) {
  failures.push(cause);
  emit("owner_failed", { causes: networkFailure(cause) });
  stop("owner_failed");
} finally {
  clearTimeout(deadline);
  stop(reason);
  // the worker owner allows 90 seconds before stopping EC2 on cancellation.
  const cleanup = AbortSignal.timeout(Math.max(0, cleanupEndsAt - Date.now()));
  cleanupPhase("workers");
  const contexts = await Promise.allSettled([...slots, ...(seed ? [seed] : [])].map(closeSlot));
  for (const result of contexts) if (result.status === "rejected") failures.push(result.reason);
  await Promise.allSettled(work);
  await Promise.allSettled(captures);
  for (const session of sessions) session.close();
  const joined = await Promise.allSettled([
    ...sessions.map((session) => session.joined),
    ...browsers.map((browser) => browser.close()),
  ]);
  for (const result of joined) if (result.status === "rejected") failures.push(result.reason);
  const clean = async (operation: () => Promise<void>) => {
    while (!cleanup.aborted) {
      try {
        await operation();
        return;
      } catch (cause) {
        emit("cleanup_retry", { stage: cleanupStage, causes: networkFailure(cause) });
        if (cleanup.aborted) {
          failures.push(cause);
          return;
        }
        await delay(1_000, undefined, { signal: cleanup }).catch(() => {});
      }
    }
    failures.push(new Error("cleanup deadline"));
  };
  cleanupPhase("runs");
  await Promise.all([...runs.keys()].map((id) => clean(() => closeRun(id, cleanup))));
  const pending = [...identities];
  cleanupPhase("identities");
  await Promise.all(
    Array.from({ length: 8 }, async () => {
      for (let id = pending.pop(); id; id = pending.pop()) {
        const publisherID = id;
        await clean(async () => {
          const result = await revokePublisher({
            ...management(cleanup),
            path: { ...deploymentPath, publisher: publisherID },
            query,
          });
          assert.equal(result.response?.status, 204, "cannot revoke browser publisher");
          identities.delete(publisherID);
          own();
          emit("identity_revoked", { publisherID });
        });
      }
    }),
  );
  try {
    cleanupPhase("inventory");
    const after = await inventory(cleanup);
    for (const id of enrolled)
      assert(after.find((publisher) => publisher.publisher_identity_id === id)?.revoked_at);
    for (const previous of before) {
      const retained = after.find(
        (publisher) => publisher.publisher_identity_id === previous.publisher_identity_id,
      );
      assert(
        retained &&
          retained.key_id === previous.key_id &&
          retained.revoked_at === previous.revoked_at,
      );
      assert.deepEqual(retained.services, previous.services);
    }
    const directory = statSync(config.seedProfile);
    assert.equal(directory.ino, seedDirectory.ino);
    assert.equal(directory.dev, seedDirectory.dev);
    cleanupPhase("fleet");
    const response = await fetch(`https://${fleet.site}/__keepalive/peers`, { signal: cleanup });
    assert(noReachableHost(response), "demo fleet still has a reachable publisher");
    await response.body?.cancel();
    assert.equal(runs.size, 0);
    assert.equal(identities.size, 0);
    emit("cleanup_verified", {
      seedPreserved: true,
      existingIdentitiesPreserved: true,
      fleetEmpty: true,
    });
  } catch (cause) {
    failures.push(cause);
    emit("cleanup_failed", { stage: cleanupStage, causes: networkFailure(cause) });
  }
  process.off("SIGINT", interrupt);
  process.off("SIGTERM", interrupt);
  clearTimeout(forceCleanup);
  emit("end", {
    reason,
    peakStartup,
    peakVerified: peak,
    closedRuns: closed.size,
    newIdentities: enrolled.size,
    readerTotals,
    readerRegions: Object.fromEntries(readerRegions),
    routing: routing.snapshot(),
    seedRouting: seedRouting.snapshot(),
    successfulReadLatencyMs: distribution(readerLatencies),
    failures: failures.length,
  });
  process.exitCode = reason === "complete" && failures.length === 0 ? 0 : 1;
}
