import assert from "node:assert/strict";
import { mkdir, mkdtemp } from "node:fs/promises";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { parseArgs } from "node:util";
import { chromium, type BrowserContext } from "playwright";
import { fleet } from "../src/fleet.ts";
import { hostOrigin } from "../src/peers/host.ts";
import { parseRelease, RELEASE_PATH } from "../src/release.ts";
import { BoundedNetwork, SmokeError } from "../tests/bounded-network.ts";
import { stopTurn } from "../tests/browser-samples.ts";
import { verifyRestart } from "../tests/restart.ts";

const { values } = parseArgs({
  options: {
    release: { type: "string" },
    "profile-dir": { type: "string" },
    "approve-production-lifecycle": { type: "boolean", default: false },
  },
});
assert(values.release && /^[a-f0-9]{64}$/.test(values.release), "pass the expected --release ID");
assert(values["profile-dir"], "pass a private --profile-dir for the production seed");
assert(values["approve-production-lifecycle"], "explicitly approve the production lifecycle check");
const profile = resolve(values["profile-dir"], "keepalive-prod");
await mkdir(profile, { recursive: true, mode: 0o700 });
const fresh = await mkdtemp(join(tmpdir(), "keepalive-volunteer-"));
const site = `https://${fleet.site}`;
const start = `https://${fleet.start}`;
const control = "https://control.tnl.dev";
const assets = new Map<string, number>();
const contexts = new Set<BrowserContext>();
const failures: unknown[] = [];
const network = new BoundedNetwork({
  bytes: 128 * 1024 * 1024,
  milliseconds: 600_000,
  allow: (url) =>
    url.protocol === "https:" &&
    ([site, start, control].includes(url.origin) || !!hostOrigin(url.origin, fleet.parent)),
  responseLimit: (url) =>
    assets.get(url.pathname.replace(/^\/__keepalive\/artifact/, "")) ?? 256 * 1024,
});
const closing = new Map<BrowserContext, Promise<void>>();
function close(context: BrowserContext) {
  let work = closing.get(context);
  if (!work) {
    work = (async () => {
      try {
        for (const page of context.pages()) {
          const stop = page.getByRole("button", { name: "stop", exact: true });
          if (await stop.isVisible()) await stopTurn(page);
        }
      } catch (cause) {
        failures.push(cause);
      } finally {
        await context.close().catch((cause: unknown) => failures.push(cause));
        contexts.delete(context);
      }
    })();
    closing.set(context, work);
  }
  return work;
}
network.lifetime.signal.addEventListener("abort", () => {
  void Promise.all([...contexts].map(close));
});
const interrupt = () => network.stop(new DOMException("Restart check interrupted.", "AbortError"));
process.once("SIGINT", interrupt);
process.once("SIGTERM", interrupt);
const open = async (path: string) => {
  network.lifetime.signal.throwIfAborted();
  const context = await chromium.launchPersistentContext(path, {
    channel: "chrome",
    serviceWorkers: "block",
  });
  contexts.add(context);
  if (network.lifetime.signal.aborted) {
    await close(context);
    network.lifetime.signal.throwIfAborted();
  }
  await network.attach(context);
  return context;
};
try {
  const manifest = await parseRelease(await (await network.fetch(start + RELEASE_PATH)).json());
  assert.equal(manifest.id, values.release, "release changed");
  for (const asset of manifest.assets) assets.set(asset.path, asset.size);
  await verifyRestart({
    site,
    start,
    parent: fleet.parent,
    control,
    releaseID: values.release,
    openSeed: () => open(profile),
    openVolunteer: () => open(fresh),
    get: network.fetch,
    closeContext: close,
    emit: (event, data) => console.log(JSON.stringify({ event, ...data })),
  });
} catch (cause) {
  failures.push(cause);
} finally {
  await Promise.all([...contexts].map(close));
  network.close();
  await network.join();
  process.off("SIGINT", interrupt);
  process.off("SIGTERM", interrupt);
  console.log(JSON.stringify({ event: "network_budget", ...network.snapshot() }));
  // retain the new profile until the external owner verifies revocation.
  console.log(JSON.stringify({ event: "volunteer_profile_retained", path: fresh }));
}
const reason: unknown = network.lifetime.signal.reason;
if (reason instanceof SmokeError && !failures.includes(reason)) failures.push(reason);
if (failures.length) {
  const failure = new SmokeError("smoke.operation_failed", new AggregateError(failures));
  console.error(
    JSON.stringify({ event: "restart_failed", code: failure.code, message: failure.message }),
  );
  process.exitCode = 1;
}
