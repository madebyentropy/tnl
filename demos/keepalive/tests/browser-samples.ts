import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import type { Browser, Page } from "playwright";
import { HOST_PARENT, parseHost, type Host } from "../src/peers/host.ts";
import { STARTUP_MS } from "../src/policy.ts";
import type { Asset, Release } from "../src/release.ts";
import { copyTransfers, periodic, probeHost, type RecordSample } from "./measure.ts";
import { hostUpdate } from "../src/hosting/messages.ts";
import { campaignTurnEvidence } from "./campaign-diagnostics.ts";

// these marks use the page's monotonic clock. convert milestones to epoch
// milliseconds in the browser before comparing them to the harness timeline.
export function readTurn() {
  function mark(name: string) {
    return performance.getEntriesByName(`keepalive ${name}`, "mark").at(-1) as
      | PerformanceMark
      | undefined;
  }
  function time(name: string) {
    const entry = mark(name);
    return entry ? Math.round(performance.timeOrigin + entry.startTime) : null;
  }
  const outcome: unknown = mark("ended")?.detail;
  const published: unknown = mark("published")?.detail;
  return {
    published,
    diagnostic: mark("diagnostic")?.detail as unknown,
    publisherDiagnostic: mark("publisher diagnostic")?.detail as unknown,
    invitation: mark("invited")?.detail as unknown,
    outcome:
      outcome === "failed" ||
      outcome === "expired" ||
      outcome === "stopped" ||
      outcome === "completed"
        ? outcome
        : null,
    volunteeredAt: time("volunteered"),
    invitedAt: time("invited"),
    copyStartedAt: time("copying"),
    copyVerifiedAt: time("copied"),
    publishedAt: time("published"),
    endedAt: time("ended"),
    verificationMs:
      performance.getEntriesByName("keepalive verify", "measure").at(-1)?.duration ?? null,
  };
}

export function turnDiagnostic(value: unknown) {
  const parsed = hostUpdate.safeParse(value);
  return parsed.success && (parsed.data.type === "failed" || parsed.data.type === "stopped")
    ? parsed.data
    : undefined;
}

export async function stopTurn(page: Page) {
  await page.getByRole("button", { name: "stop", exact: true }).click({ timeout: 5_000 });
  await page.waitForFunction(
    () => performance.getEntriesByName("keepalive ended", "mark").length > 0,
    undefined,
    { timeout: 10_000 },
  );
  const outcome: unknown = await page.evaluate(
    () =>
      (performance.getEntriesByName("keepalive ended", "mark").at(-1) as PerformanceMark).detail,
  );
  assert.equal(outcome, "stopped", "browser did not stop its turn cleanly");
}

export async function observeTurn(
  page: Page,
  turn: number,
  release: Release,
  startOrigin: string,
  asset: Asset,
  click: () => Promise<void>,
  emit: RecordSample,
  parent = HOST_PARENT,
  get = fetch,
) {
  const session = await page.context().newCDPSession(page);
  const transfers = copyTransfers(release, startOrigin, parent);
  session.on("Network.requestWillBeSent", (e) =>
    transfers.request(e.requestId, e.request.url, e.request.method),
  );
  session.on("Network.responseReceived", (e) => transfers.response(e.requestId, e.response.status));
  session.on("Network.loadingFinished", (e) => transfers.finish(e.requestId, e.encodedDataLength));
  session.on("Network.loadingFailed", (e) => transfers.fail(e.requestId));
  let verifiedAt: number | null = null;
  let outcome = "incomplete";
  try {
    await session.send("Network.enable");
    await click();
    await page.waitForFunction(
      () =>
        Boolean(
          performance.getEntriesByName("keepalive invited").length ||
          performance.getEntriesByName("keepalive copying").length ||
          performance.getEntriesByName("keepalive ended").length,
        ),
      undefined,
      { timeout: STARTUP_MS },
    );
    await page.waitForFunction(
      () =>
        Boolean(
          performance.getEntriesByName("keepalive published").length ||
          performance.getEntriesByName("keepalive ended").length,
        ),
      undefined,
      { timeout: STARTUP_MS + 16_000 },
    );
    const local = await page.evaluate(readTurn);
    const host = parseHost(local.published, parent);
    assert(host && !local.outcome, "turn did not publish");
    emit("publisher", { turn, host });
    const deadline = AbortSignal.timeout(
      Math.max(
        1,
        Math.min(
          STARTUP_MS,
          (local.invitedAt ?? local.volunteeredAt ?? Date.now()) + STARTUP_MS - Date.now(),
        ),
      ),
    );
    for (;;) {
      const result = await probeHost(host, asset, deadline, get, parent);
      if (result.ok) break;
      emit("startup_probe_miss", { turn, ...result.observation });
      if (deadline.aborted) {
        outcome = "probe_failed";
        throw new Error("publisher did not serve the pinned asset before the startup deadline", {
          cause: result.failure,
        });
      }
      await delay(250);
    }
    verifiedAt = Date.now();
    await page.locator(".host-activity").waitFor({ timeout: STARTUP_MS });
    outcome = "verified";
    return host;
  } finally {
    const local = await page.evaluate(readTurn).catch(() => null);
    const {
      published: _host,
      outcome: ended,
      diagnostic: rawDiagnostic,
      invitation,
      publisherDiagnostic,
      ...times
    } = local ?? {};
    const diagnostic = turnDiagnostic(rawDiagnostic);
    const invited = local?.invitedAt;
    emit("turn", {
      turn,
      ...times,
      ...campaignTurnEvidence({ invitation, publisherDiagnostic }),
      verifiedAt,
      outcome: ended ?? outcome,
      ...(diagnostic === undefined ? {} : { diagnostic }),
      invitationToVerifiedMs: verifiedAt !== null && invited != null ? verifiedAt - invited : null,
      ...transfers.snapshot(),
    });
    await session.detach().catch(() => {
      if (!page.isClosed()) throw new Error("could not detach copy observer");
    });
  }
}

// an isolated, inert tab makes real Chromium requests from the public origin.
// the synthetic document is local; only the checked HTML and asset hit the proxy.
export async function visitorProbe(browser: Browser, site: URL, files: readonly Asset[]) {
  const page = await browser.newPage({ serviceWorkers: "block" });
  const shell = new URL("/__keepalive/measurement-tab", site).href;
  try {
    await page.route(shell, (route) =>
      route.fulfill({ contentType: "text/html", body: "<!doctype html><title>probe</title>" }),
    );
    await page.goto(shell);
  } catch (error) {
    await page.close();
    throw error;
  }
  return {
    close: () => page.close(),
    async sample() {
      return page.evaluate(async (assets) => {
        const start = performance.now();
        // one budget for the complete page-plus-script observation.
        const deadline = AbortSignal.timeout(6_000);
        let status: number | null = null;
        for (const asset of assets) {
          const stage = asset.path === "/index.html" ? "page" : "script";
          status = null;
          try {
            const response = await fetch(asset.path === "/index.html" ? "/" : asset.path, {
              cache: "no-store",
              credentials: "omit",
              redirect: "error",
              signal: deadline,
            });
            status = response.status;
            if (status !== 200 || !response.body) {
              await response.body?.cancel();
              return { ok: false, status, stage, reason: "status", ms: performance.now() - start };
            }
            const bytes = new Uint8Array(asset.size);
            const reader = response.body.getReader();
            let offset = 0;
            for (;;) {
              const chunk = await reader.read();
              if (chunk.done) break;
              if (chunk.value.length > bytes.length - offset) {
                await reader.cancel();
                return {
                  ok: false,
                  status,
                  stage,
                  reason: "integrity",
                  ms: performance.now() - start,
                };
              }
              bytes.set(chunk.value, offset);
              offset += chunk.value.length;
            }
            if (
              offset !== asset.size ||
              Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (b) =>
                b.toString(16).padStart(2, "0"),
              ).join("") !== asset.sha256
            )
              return {
                ok: false,
                status,
                stage,
                reason: "integrity",
                ms: performance.now() - start,
              };
            deadline.throwIfAborted();
          } catch (error) {
            return {
              ok: false,
              status,
              stage,
              reason: deadline.aborted ? "deadline" : "network",
              errorName:
                error instanceof Error &&
                ["TypeError", "AbortError", "TimeoutError"].includes(error.name)
                  ? error.name
                  : "unknown",
              ms: performance.now() - start,
            };
          }
        }
        return { ok: true, status, reason: "verified", ms: performance.now() - start };
      }, files);
    },
  };
}

// count only independently verified test participants in this sampling round;
// a persistent URL answering for a different run is a miss.
export function observeHosts(
  hosts: ReadonlyMap<number, Host>,
  asset: Asset,
  emit: RecordSample,
  parent = HOST_PARENT,
) {
  return periodic(
    20_000,
    async (signal) => {
      const pending = [...hosts];
      const verified = new Set<string>();
      const count = pending.length;
      const beganAt = Date.now();
      const check = async () => {
        for (let entry = pending.pop(); entry && !signal.aborted; entry = pending.pop()) {
          const [turn, host] = entry;
          const result = await probeHost(host, asset, signal, fetch, parent);
          if (!signal.aborted) {
            if (result.ok) verified.add(host.publisherID);
            emit("host_probe", { turn, ...result.observation });
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(8, count) }, check));
      if (!signal.aborted)
        emit("hosts", { beganAt, participants: count, verifiedHosts: verified.size });
    },
    (slots) => emit("host_probe_skipped", { slots }),
  );
}
