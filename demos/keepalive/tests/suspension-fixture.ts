import { publisher, publish } from "@madebyentropy/tnl/browser";
import {
  appAuthorization,
  check,
  fixtureCall,
  fixtureSchema,
} from "../../../packages/ts/test/portable-publisher-integration/fixture.ts";
import { installPublisherFixtureHost } from "../../../packages/ts/test/portable-publisher-integration/host.ts";
import { createProxy, type ProxyRead } from "../src/edge/proxy.ts";
import { parseHost, PEERS_PATH } from "../src/peers/host.ts";
import { peerServer } from "../src/peers/http.ts";
import { digest, WASM_PATH, WORKER_PATH, type Release } from "../src/release.ts";
import { installPeerFixture } from "./peer-fixture.ts";

const files = new Map([
  ["/index.html", "<!doctype html><title>awake host</title>"],
  ["/app.js", "export const complete = 'an awake host served every byte';"],
  [WORKER_PATH, "fixture worker"],
  [WASM_PATH, "fixture wasm"],
]);
async function release(): Promise<Release> {
  const assets = await Promise.all(
    [...files].map(async ([path, body]) => {
      const bytes = new TextEncoder().encode(body);
      return { path, size: bytes.length, sha256: await digest(bytes) };
    }),
  );
  return { id: await digest(new TextEncoder().encode(JSON.stringify(assets))), assets };
}

let active:
  | {
      stop(): Promise<void>;
      hold(enabled: boolean): void;
      state(): { started: boolean; canceled: boolean };
    }
  | undefined;

export async function startSuspensionHost(input: unknown, sibling: boolean, first?: unknown) {
  const fixture = fixtureSchema.parse(input);
  installPublisherFixtureHost(fixture);
  const hop = installPeerFixture(fixture);
  const manifest = await release();
  const lifetime = new AbortController();
  let held = false,
    started = false,
    canceled = false;
  let finish: (() => void) | undefined;
  const peers = peerServer(
    manifest.id,
    [location.origin],
    async (request) => {
      const path = new URL(request.url).pathname;
      if (path === "/probe") return new Response("awake publisher");
      const body = files.get(path);
      if (body === undefined) return new Response(null, { status: 404 });
      if (!held || path !== "/app.js") return new Response(body);
      started = true;
      return new Response(
        new ReadableStream({
          start(controller) {
            const bytes = new TextEncoder().encode(body);
            controller.enqueue(bytes.slice(0, 5));
            finish = () => {
              if (!canceled) {
                controller.enqueue(bytes.slice(5));
                controller.close();
              }
              finish = undefined;
            };
          },
          cancel() {
            canceled = true;
          },
        }),
      );
    },
    lifetime.signal,
  );
  const owner = await publisher(appAuthorization(fixture)).catch(async (error: unknown) => {
    lifetime.abort();
    hop.restore();
    await peers.stop();
    throw error;
  });
  const stop = async () => {
    lifetime.abort();
    finish?.();
    const results = await Promise.allSettled([peers.stop(), owner.close()]);
    hop.restore();
    const failures = results.flatMap((r) => (r.status === "rejected" ? [r.reason as unknown] : []));
    if (failures.length) throw new AggregateError(failures, "suspended publisher cleanup failed");
  };
  try {
    const publication = await publish(owner, "exact", peers.fetch, { signal: lifetime.signal });
    const host = parseHost({
      origin: publication.publisherURL,
      publisherID: owner.publisherIdentityID,
      runID: publication.run?.serviceRunID,
      runNumber: publication.run?.runNumber,
    });
    check(host, "suspension host omitted its exact run");
    const inviter = first === undefined ? undefined : parseHost(first);
    check(
      sibling === (first !== undefined) && (first === undefined || inviter),
      "invalid first suspension host",
    );
    await peers.start(
      host,
      Date.now(),
      inviter,
      undefined,
      () => {},
      () => false,
    );
    check(
      (await fixtureCall(fixture, "/observe", host.origin)).status === 200,
      "suspension host did not serve real visitor TLS",
    );
    active = {
      stop,
      hold(enabled) {
        held = enabled;
        if (enabled) {
          started = false;
          canceled = false;
        } else finish?.();
      },
      state: () => ({ started, canceled }),
    };
    return host;
  } catch (error) {
    const cleanup = await Promise.allSettled([stop()]);
    throw new AggregateError(
      [error, ...cleanup.flatMap((r) => (r.status === "rejected" ? [r.reason as unknown] : []))],
      "could not start suspension host",
    );
  }
}

export function holdSuspensionBody(enabled: boolean) {
  check(active, "suspension publisher is not running");
  active.hold(enabled);
}
export function suspensionBodyState() {
  return active?.state();
}
export async function stopSuspensionHost() {
  await active?.stop();
  active = undefined;
}

let proxy: ReturnType<typeof createProxy> | undefined;
let proxyHop: ReturnType<typeof installPeerFixture> | undefined;
let origins: string[] = [];
let sharedOrigin: string;
let sharedTarget: string;
let reads: ProxyRead[] = [];
let attempts: { origin: string; targetOrigin: string; path: string; status: number | null }[] = [];
export async function startSuspensionProxy(input: unknown, hosts: unknown[]) {
  const fixture = fixtureSchema.parse(input);
  proxyHop?.restore();
  proxyHop = installPeerFixture(fixture);
  const known = hosts.map((host) => parseHost(host));
  check(known.length === 2 && known.every((host) => host !== undefined), "two hosts required");
  origins = known.map((host) => host.origin);
  sharedOrigin = `https://site.${fixture.publisher_alias_parent}`;
  const manifest = await release();
  attempts = [];
  reads = [];
  const get = Object.assign(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const target = url.origin === sharedOrigin ? new URL(url.pathname, sharedTarget) : url;
    const attempt = {
      origin: url.origin,
      targetOrigin: target.origin,
      path: url.pathname,
      status: null as number | null,
    };
    attempts.push(attempt);
    // the fixture's shared address selects a real publisher without revealing
    // that identity to the proxy. every read still uses real visitor TLS,
    // ingress and relays; no fixture supplies file bytes or invents health.
    const response = await fetch(target, init);
    attempt.status = response.status;
    return response;
  }, globalThis.fetch);
  proxy = createProxy(manifest, get, undefined, (read) => reads.push(read));
  // each real peer report seeds its own host; the proxy does not need gossip
  // convergence or an arbitrary sleep before exercising suspension.
  for (const host of known) {
    check(host, "invalid suspension host");
    check(
      (await proxy.peers(new Request(location.origin + PEERS_PATH), host.origin)).ok,
      "proxy did not discover a suspension publisher",
    );
  }
  attempts = [];
}
export function suspensionAttempts() {
  return { attempts, reads };
}
export async function suspensionSample(firstOrigin: string, milliseconds = 6_000) {
  check(proxy, "suspension proxy is not running");
  check(origins.includes(firstOrigin), "suspension requires a fixture publisher");
  sharedTarget = firstOrigin;
  attempts = [];
  reads = [];
  const began = performance.now();
  const response = await proxy.file(
    new Request(location.origin + "/app.js", {
      signal: AbortSignal.timeout(milliseconds),
    }),
    sharedOrigin,
  );
  const body = await response.text();
  check(response.ok && body === files.get("/app.js"), "suspension returned an incomplete file");
  return {
    status: response.status,
    elapsedMs: performance.now() - began,
    attempts: [...attempts],
    reads: [...reads],
  };
}
