import { fileURLToPath } from "node:url";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { build } from "esbuild";
import { chromium } from "playwright";
import { beforeAll, expect, test } from "vitest";
import { hostWordsEsbuild } from "../scripts/host-words.ts";
import { startPage } from "../scripts/page.ts";
import { siteHeaders } from "../src/edge/proxy.ts";
import { Gossip } from "../src/peers/gossip.ts";
import { pageHost as host } from "./page-host.ts";
import { HEARTBEAT_MS } from "../src/peers/presence.ts";
import { UPLOAD_BYTES } from "../src/policy.ts";
import { ARTIFACT_PREFIX, digest, WASM_PATH, WORKER_PATH, type Release } from "../src/release.ts";
import { pageBundle } from "./page-bundle.ts";
import { PATH_CHECK, observePath } from "../src/path.ts";
import { pagePathTiming } from "../src/path-display.ts";
import { pathHeaders } from "./path-headers.ts";

let site:
  | {
      files: Map<string, Buffer>;
      initial: Set<string>;
      turn: string;
      tree: string;
      path: string;
      pathFiles: Set<string>;
      release: Release;
    }
  | undefined;
beforeAll(async () => {
  const { files, chunks, initial } = await pageBundle();
  const worker = await build({
    entryPoints: [fileURLToPath(new URL("./page-worker.ts", import.meta.url))],
    bundle: true,
    format: "esm",
    write: false,
    plugins: [hostWordsEsbuild],
  });
  const code = worker.outputFiles[0]?.contents;
  const turn = chunks.find((chunk) =>
    chunk.moduleIds.some((id) => id.endsWith("/page/turn.tsx")),
  )?.fileName;
  const tree = chunks.find((chunk) =>
    chunk.moduleIds.some((id) => id.endsWith("/page/hosts.tsx")),
  )?.fileName;
  const path = chunks.find((chunk) =>
    chunk.moduleIds.some((id) => id.endsWith("/page/path.tsx")),
  )?.fileName;
  if (!code || !turn || !tree || !path)
    throw new Error("Missing fixture worker or optional chunks.");
  files.set(WORKER_PATH, Buffer.from(code));
  files.set(WASM_PATH, Buffer.from("unused by the fixture worker"));
  const assets = await Promise.all(
    [...files].map(async ([path, bytes]) => ({
      path,
      size: bytes.length,
      sha256: await digest(bytes),
    })),
  );
  const release = { id: await digest(new TextEncoder().encode(JSON.stringify(assets))), assets };
  const pathFiles = new Set<string>();
  const collectPath = (name: string) => {
    if (pathFiles.has(`/${name}`)) return;
    const chunk = chunks.find((chunk) => chunk.fileName === name);
    if (!chunk) throw new Error("Missing path dependency.");
    pathFiles.add(`/${name}`);
    chunk.imports.forEach(collectPath);
  };
  collectPath(path);
  site = {
    files,
    initial,
    turn: `/${turn}`,
    tree: `/${tree}`,
    path: `/${path}`,
    pathFiles,
    release,
  };
});

async function fixture(
  options: {
    bootstrap?: boolean;
    javaScriptEnabled?: boolean;
    clock?: boolean;
    ingressAgeMs?: number;
  } = {},
) {
  const built = site;
  if (!built) throw new Error("Missing built fixture.");
  const browser = await chromium.launch({ channel: "chrome" });
  let navigation: Server | undefined;
  const closeNavigation = () =>
    new Promise<void>((resolve, reject) => {
      if (!navigation) return resolve();
      navigation.close((error) => (error ? reject(error) : resolve()));
    });
  try {
    const page = await browser.newPage({ javaScriptEnabled: options.javaScriptEnabled ?? true });
    page.setDefaultTimeout(5_000);
    const errors: string[] = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => {
      if (message.text().includes("Content Security Policy")) errors.push(message.text());
    });
    const state = {
      now: Date.now(),
      checkins: 0,
      uploads: 0,
      treeReads: 0,
      peers: 0,
      workers: 0,
      released: 0,
      unavailable: options.bootstrap ?? false,
      presenceFailure: false,
      failTree: false,
      failTurn: false,
      failCertificate: false,
      failWorkerStop: false,
      corrupt: "",
      holdTurn: false,
      turnRequested: false,
      pathReads: 0,
      pagePath: true,
    };
    const copied = new Set<string>();
    const scripts = new Set<string>();
    const heldTurn = Promise.withResolvers<void>();
    const close = async () => {
      heldTurn.resolve();
      const results = await Promise.allSettled([browser.close(), closeNavigation()]);
      const failures = results.flatMap((result) =>
        result.status === "rejected" ? [result.reason] : [],
      );
      if (failures.length) throw new AggregateError(failures);
    };
    // keep navigation timing backed by an HTTP response, not synthetic timing.
    navigation = createServer((_request, response) => {
      const index = built.files.get("/index.html");
      if (!index) throw new Error("Missing page.");
      const body = options.bootstrap
        ? startPage(index.toString(), "keepalive.example.test")
        : index;
      const headers: Record<string, string> = siteHeaders("text/html");
      const measuredAt = Date.now() - (options.ingressAgeMs ?? 0);
      if (state.pagePath && !options.bootstrap)
        headers["Server-Timing"] = pagePathTiming(
          observePath(
            new Headers({
              ...pathHeaders(host.runID),
              "Tnl-Publisher-Rtt-Ms": "12",
              "Tnl-To-Publisher-Publisher-Connection-Slot": "1",
            }),
            built.release.id,
            host.runID,
            "00000000-0000-4000-8000-000000000001",
          ),
          "SJC",
          "quiet-pine",
          {
            clientRTTMs: 8.25,
            ...(options.ingressAgeMs === undefined
              ? {}
              : {
                  ingressRTTMs: 21.25,
                  ingressRTTObservedAt: new Date(measuredAt).toISOString(),
                  ingressRTTExpiresAt: new Date(measuredAt + 15_000).toISOString(),
                }),
          },
        );
      response.writeHead(200, headers);
      response.end(body);
    });
    const listening = once(navigation, "listening");
    navigation.listen(0, "127.0.0.1");
    await listening;
    const address = navigation.address();
    if (address === null || typeof address === "string")
      throw new Error("Missing navigation address.");
    const origin = `http://127.0.0.1:${address.port}`;
    page.on("worker", () => state.workers++);
    await page.addInitScript(() => localStorage.setItem("keepalive.host-name", "quiet-pine"));
    if (options.clock !== false) await page.clock.install({ time: state.now });
    await page.route("**/*", async (route) => {
      const url = new URL(route.request().url());
      if (route.request().isNavigationRequest() && url.origin === origin) {
        await route.continue();
        return;
      }
      if (url.pathname.endsWith(".js") && url.origin !== host.origin) scripts.add(url.pathname);
      const json = (value: unknown) =>
        route.fulfill({
          status: 200,
          contentType: "application/json",
          headers: { "Access-Control-Allow-Origin": "*" },
          body: JSON.stringify(value),
        });
      if (route.request().method() === "OPTIONS") {
        await route.fulfill({
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "X-Keepalive-Ready, X-Keepalive-Release",
            "Access-Control-Allow-Methods": "GET, POST",
          },
        });
      } else if (url.pathname === "/__keepalive/release") await json(built.release);
      else if (url.pathname === "/__keepalive/audience") await route.fulfill({ status: 204 });
      else if (url.pathname === PATH_CHECK) {
        state.pathReads++;
        await route.fulfill({ status: 503 });
      } else if (url.pathname === "/__keepalive/peers") {
        state.peers++;
        if (state.unavailable)
          await route.fulfill({ status: 503, headers: { "X-Keepalive-No-Reachable-Host": "1" } });
        else await json(new Gossip(built.release.id, host, state.now - 60_000).message(state.now));
      } else if (url.pathname === "/__keepalive/presence") {
        state.checkins++;
        if (state.unavailable || state.presenceFailure)
          await route.fulfill({ status: 503, headers: { "Access-Control-Allow-Origin": "*" } });
        else
          await json({
            host,
            startedAt: state.now - 60_000,
            tabs: 12,
            hosts: 2,
            saturated: false,
            fallback: [],
          });
      } else if (url.pathname === "/__keepalive/tree") {
        state.treeReads++;
        await json({
          hostRunID: host.runID,
          hosts: [{ ...host, name: "quiet-pine", left: false }],
        });
      } else if (url.pathname === "/__keepalive/wait")
        await json("00000000-0000-4000-8000-000000000001");
      else if (url.pathname === "/__keepalive/upload") {
        expect(route.request().postDataBuffer()?.length).toBe(UPLOAD_BYTES);
        state.uploads++;
        await route.fulfill({ status: 204, headers: { "Access-Control-Allow-Origin": "*" } });
      } else if (url.pathname === "/__keepalive/config") {
        await json({
          controlURL: "https://control.example.test",
          project: "team/site",
          reference: `setup_${"A".repeat(22)}`,
          siteOrigin: state.failWorkerStop
            ? "https://fail-stop.example.test"
            : "https://keepalive.example.test",
          startHost: "start.example.test",
        });
      } else if (url.pathname === "/__keepalive/certificate") {
        if (state.failCertificate)
          await route.fulfill({ status: 403, headers: { "Access-Control-Allow-Origin": "*" } });
        else
          await json({
            bundle: {
              expiresAt: state.now + 7 * 24 * 60 * 60_000,
              certificate: {
                certificatePEM: "fixture certificate",
                privateKeyPEM: "fixture key",
              },
            },
            knownHosts: 1,
          });
      } else if (url.pathname === "/__keepalive/invitation") {
        state.released++;
        await route.fulfill({ status: 204, headers: { "Access-Control-Allow-Origin": "*" } });
      } else {
        const path =
          url.pathname === "/" ? "/index.html" : url.pathname.replace(ARTIFACT_PREFIX, "");
        if (path === built.turn && url.origin !== host.origin) {
          state.turnRequested = true;
          if (state.failTurn) {
            await route.fulfill({ status: 503 });
            return;
          }
          if (state.holdTurn) await heldTurn.promise;
        }
        if (path === built.tree && state.failTree) {
          await route.abort();
          return;
        }
        let body = built.files.get(path);
        if (body === undefined) {
          if (path !== "/favicon.svg") errors.push(`Unexpected request: ${url.href}`);
          await route.fulfill({ status: 404 });
          return;
        }
        if (url.origin === host.origin || url.pathname.startsWith(ARTIFACT_PREFIX)) {
          copied.add(path);
          if (path === state.corrupt) body = Buffer.alloc(body.length, 1);
        }
        if (url.pathname === "/" && options.bootstrap)
          body = Buffer.from(startPage(body.toString(), "keepalive.example.test"));
        await route.fulfill({
          body,
          headers: {
            ...siteHeaders(
              path.endsWith(".html")
                ? "text/html"
                : path.endsWith(".css")
                  ? "text/css"
                  : "text/javascript",
            ),
            "Access-Control-Allow-Origin": "*",
          },
        });
      }
    });
    return {
      page,
      state,
      scripts,
      copied,
      errors,
      built,
      releaseTurn: () => heldTurn.resolve(),
      close,
      async advance(milliseconds: number) {
        state.now += milliseconds;
        await page.clock.runFor(milliseconds);
      },
      async open() {
        await page.goto(origin);
      },
    };
  } catch (error) {
    const results = await Promise.allSettled([browser.close(), closeNavigation()]);
    throw new AggregateError([
      error,
      ...results.flatMap((result) => (result.status === "rejected" ? [result.reason] : [])),
    ]);
  }
}

test("a serving failure racing a requested stop retains its diagnostic and failed outcome", async () => {
  const f = await fixture({ clock: false });
  try {
    f.state.failWorkerStop = true;
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive", exact: true }).click();
    await f.page.locator(".host-activity").waitFor();
    await f.page.getByRole("button", { name: "stop", exact: true }).click();
    await f.page
      .getByText("This tab couldn't host the site. Try again.", { exact: true })
      .waitFor();
    const evidence = await f.page.evaluate(() => ({
      outcome: (performance.getEntriesByName("keepalive ended").at(-1) as PerformanceMark).detail,
      diagnostic: (performance.getEntriesByName("keepalive diagnostic").at(-1) as PerformanceMark)
        .detail,
    }));
    expect(evidence).toEqual({
      outcome: "failed",
      diagnostic: {
        type: "failed",
        diagnostic: {
          stage: "serving",
          reason: "transport",
          causes: [{ name: "Error", code: "ECONNRESET" }],
        },
      },
    });
  } finally {
    await f.close();
  }
});

test("the production page checks in, expands hosts, volunteers and stops under CSP", async () => {
  const f = await fixture();
  try {
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
    // volunteering is available before the initial presence request completes.
    await expect.poll(() => f.state.checkins).toBe(1);
    expect(f.state.treeReads).toBe(0);
    await f.page.getByLabel("network path", { exact: true }).waitFor();
    expect(f.scripts).toEqual(new Set([...f.built.initial, ...f.built.pathFiles]));
    await f.page.getByText("hosts", { exact: true }).click();
    await f.page.getByText("quiet-pine", { exact: true }).waitFor();
    expect(f.state.treeReads).toBe(1);
    await f.page.getByText("hosts", { exact: true }).click();
    await f.advance(HEARTBEAT_MS / 2);
    expect(f.state.checkins).toBe(1);
    expect(f.state.treeReads).toBe(1);
    // renew even in a background tab; countdown ticks do not renew the query.
    await f.page.evaluate(() => {
      Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await f.advance(HEARTBEAT_MS / 2 + 1_000);
    await expect.poll(() => f.state.checkins).toBe(2);
    await f.page.getByRole("button", { name: "i'll keep it alive" }).click();
    await f.page.getByText("15:00 left in your turn").waitFor();
    await f.page.getByText("7 requests", { exact: true }).waitFor();
    expect(f.state.uploads).toBe(1);
    expect(f.copied).toEqual(new Set(f.built.files.keys()));
    expect(f.state.workers).toBe(1);
    await f.page.getByRole("button", { name: "sound: on" }).click();
    expect(
      await f.page.getByRole("button", { name: "sound: off" }).getAttribute("aria-pressed"),
    ).toBe("false");
    await f.advance(1_000);
    await f.page.getByText("14:59 left in your turn").waitFor();
    await f.page.getByRole("button", { name: "stop", exact: true }).click();
    await f.page.getByText("Thanks for hosting.", { exact: true }).waitFor();
    await f.page.getByText("7 requests handled").waitFor();
    await f.page.getByRole("button", { name: "volunteer again" }).waitFor();
    f.state.unavailable = true;
    await f.advance(HEARTBEAT_MS + 1_000);
    await f.page.getByText("No host is serving the site right now.").waitFor();
    expect(await f.page.locator(".experiment-age strong").innerText()).toBe("00h 00m 00s");
    expect(await f.page.getByRole("button", { name: "volunteer again" }).count()).toBe(0);
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test.each([320, 390, 480, 481, 768, 1440])(
  "the page shows its navigation path without checks or extra copy at %ipx",
  async (width) => {
    // the fake performance clock has no real navigation entries.
    const f = await fixture({ clock: false });
    try {
      await f.page.setViewportSize({ width, height: 900 });
      await f.open();
      await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
      expect(f.state.pathReads).toBe(0);
      const diagram = f.page.getByLabel("network path", { exact: true });
      await expect.poll(() => diagram.textContent()).toContain("aws:us-west-1");
      expect(await diagram.textContent()).toContain("edge (cloudflare:sjc)");
      expect(await diagram.textContent()).toContain("ingress (aws:us-east-1)");
      expect(await diagram.textContent()).toContain(
        "you\n | https · RTT 8.3 ms\n v\nedge (cloudflare:sjc)",
      );
      expect(await diagram.textContent()).toContain(" | https · RTT -- ms\n v\ningress");
      expect(await diagram.textContent()).not.toContain("from your browser");
      expect(await diagram.textContent()).not.toContain("tls");
      expect(await diagram.locator("[title], [role=tooltip]").count()).toBe(0);
      expect(await diagram.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
      expect(await diagram.textContent()).toContain("relay (aws:us-west-1)");
      expect(await diagram.textContent()).toContain("hosting browser (quiet-pine)");
      expect(await diagram.textContent()).toContain("access: public");
      expect(await diagram.textContent()).toContain("to publisher: relay");
      expect(await diagram.textContent()).toContain("from publisher: direct");
      expect(await diagram.textContent()).toContain("end-to-end RTT: 12.0 ms");
      expect(await diagram.textContent()).toContain("relay-publisher\n   wss · RTT 4.5 ms");
      expect(await diagram.textContent()).toContain("slot 1");
      expect(await f.page.locator("section[aria-label=keepalive] > pre").count()).toBe(1);
      expect(await f.page.getByRole("button", { name: /check path/ }).count()).toBe(0);
      expect(await f.page.locator("main").innerText()).not.toMatch(
        /You can help keep it online|Checked at| via |This check may|RTTs describe/,
      );
      expect(await f.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
        true,
      );
      f.state.pagePath = false;
      await f.open();
      await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
      expect(await diagram.textContent()).not.toContain("aws:us-west-1");
      expect(await diagram.textContent()).toContain("ingress (unknown)");
      expect(await diagram.textContent()).toContain("hosting browser (unknown)");
      expect(await diagram.textContent()).toContain(
        "you\n | https · RTT -- ms\n v\nedge (unknown)",
      );
      expect(await diagram.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
      expect(f.state.pathReads).toBe(0);
      expect(f.errors).toEqual([]);
    } finally {
      await f.close();
    }
  },
);

test("the navigation display clears expired samples without making a path request", async () => {
  const f = await fixture({ clock: false });
  try {
    await f.open();
    const diagram = f.page.getByLabel("network path", { exact: true });
    await expect.poll(() => diagram.textContent()).toContain("to publisher: relay");
    expect(await diagram.textContent()).toContain("from publisher: direct");
    await f.page.evaluate(() => {
      const now = Date.now();
      Date.now = () => now + 60_001;
    });
    await expect
      .poll(() => diagram.textContent(), { timeout: 3_000 })
      .toContain("to publisher: unknown");
    expect(await diagram.textContent()).toContain("from publisher: unknown");
    expect(await diagram.textContent()).toContain("end-to-end RTT: -- ms");
    expect(await diagram.textContent()).not.toContain("relay (");
    expect(await diagram.textContent()).toContain("hosting browser (quiet-pine)");
    expect(await diagram.textContent()).toContain("edge (cloudflare:sjc)");
    expect(f.state.pathReads).toBe(0);
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test("a cached edge ingress sample expires on its measurement clock without a path request", async () => {
  const f = await fixture({ clock: false, ingressAgeMs: 10_000 });
  try {
    await f.open();
    const diagram = f.page.getByLabel("network path", { exact: true });
    await expect.poll(() => diagram.textContent()).toContain("https · RTT 21.3 ms");
    await f.page.evaluate(() => {
      const now = Date.now();
      Date.now = () => now + 6_000;
    });
    await expect.poll(() => diagram.textContent(), { timeout: 3_000 }).not.toContain("RTT 21.3 ms");
    expect(await diagram.textContent()).toContain("RTT 8.3 ms");
    expect(await diagram.textContent()).toContain("to publisher: relay");
    expect(f.state.pathReads).toBe(0);
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test("stopping while the volunteer chunk loads never starts a late turn", async () => {
  const f = await fixture();
  try {
    f.state.holdTurn = true;
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).click();
    await expect.poll(() => f.state.turnRequested).toBe(true);
    await f.page.getByRole("button", { name: "stop", exact: true }).click();
    await f.page.getByText("This tab stopped.", { exact: true }).waitFor();
    f.releaseTurn();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
    // a second click may use the late module; only it can start a publisher.
    expect(f.state.workers).toBe(0);
    expect(f.state.released).toBe(0);
    expect(f.state.uploads).toBe(0);
    await f.page.getByRole("button", { name: "i'll keep it alive" }).click();
    await f.page.getByText("This tab is hosting.", { exact: true }).waitFor();
    expect(f.state.workers).toBe(1);
    await f.page.getByRole("button", { name: "stop", exact: true }).click();
    await f.page.getByText("Thanks for hosting.", { exact: true }).waitFor();
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test("a corrupt lazy chunk in a donor copy is rejected before starting the worker", async () => {
  const f = await fixture();
  try {
    f.state.corrupt = f.built.tree;
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).click();
    await f.page.getByRole("button", { name: "try again" }).waitFor();
    expect(f.copied.has(f.built.tree)).toBe(true);
    expect(f.state.workers).toBe(0);
    expect(f.state.released).toBe(1);
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test("a failed certificate handoff releases the invitation without starting a publisher", async () => {
  const f = await fixture();
  try {
    f.state.failCertificate = true;
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).click();
    await f.page.getByText("This tab couldn't copy the hosting certificate. Try again.").waitFor();
    expect(f.state.workers).toBe(0);
    expect(f.state.released).toBe(1);
    f.state.failCertificate = false;
    await f.page.getByRole("button", { name: "try again" }).click();
    await f.page.getByText("This tab is hosting.", { exact: true }).waitFor();
    expect(f.state.workers).toBe(1);
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test("a failed tree chunk stays isolated from reading and volunteering", async () => {
  const f = await fixture();
  try {
    f.state.failTree = true;
    await f.open();
    await f.page.getByText("hosts", { exact: true }).click();
    await f.page.getByText("Couldn't load. Reopen to retry.", { exact: true }).waitFor();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
    expect(f.state.checkins).toBe(1);
    expect(f.state.uploads).toBe(0);
    expect(f.errors).toEqual([]);
    await f.page.getByText("hosts", { exact: true }).click();
    f.state.failTree = false;
    await f.page.getByText("hosts", { exact: true }).click();
    await f.page.getByText("quiet-pine", { exact: true }).waitFor();
  } finally {
    await f.close();
  }
});

test("a failed volunteer chunk can be retried without reloading the page", async () => {
  const f = await fixture();
  try {
    f.state.failTurn = true;
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).click();
    await f.page.getByRole("button", { name: "try again" }).waitFor();
    expect(f.state.uploads).toBe(0);
    f.state.failTurn = false;
    await f.page.getByRole("button", { name: "try again" }).click();
    await f.page.getByText("This tab is hosting.", { exact: true }).waitFor();
    await f.page.getByRole("button", { name: "stop", exact: true }).click();
    await f.page.getByText("Thanks for hosting.", { exact: true }).waitFor();
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test("a missed check retains the clock and can recover without reloading", async () => {
  const f = await fixture();
  try {
    await f.open();
    await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
    // finish the first observation before failing its renewal.
    await f.page.getByText("~12 tabs · 2 hosts", { exact: true }).waitFor();
    expect(f.state.checkins).toBe(1);
    f.state.presenceFailure = true;
    await f.advance(HEARTBEAT_MS + 1_000);
    await expect.poll(() => f.state.checkins).toBeGreaterThanOrEqual(2);
    await f.page.getByText("Checking for a host…", { exact: true }).waitFor();
    expect(await f.page.getByRole("button", { name: "i'll keep it alive" }).isEnabled()).toBe(true);
    expect(await f.page.locator(".experiment-age strong").innerText()).not.toBe("00h 00m 00s");
    f.state.presenceFailure = false;
    await f.advance(13_000);
    await f.page.getByRole("button", { name: "i'll keep it alive" }).waitFor();
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});

test.each([false, true])(
  "the %s bootstrap variant remains readable without JavaScript",
  async (bootstrap) => {
    const f = await fixture({ bootstrap, javaScriptEnabled: false });
    try {
      await f.open();
      await f.page
        .getByRole("heading", { name: bootstrap ? "start keepalive" : "can we keep this alive?" })
        .waitFor();
      expect(await f.page.locator("#introduction").innerText()).toContain(
        bootstrap ? "up to one hour" : "served from people's browsers",
      );
      expect(f.scripts.size).toBe(0);
      expect(f.state.peers).toBe(0);
      expect(f.errors).toEqual([]);
    } finally {
      await f.close();
    }
  },
);

test("the bootstrap page starts without a donor and copies every pinned chunk", async () => {
  const f = await fixture({ bootstrap: true });
  try {
    await f.open();
    await f.page.getByRole("button", { name: "start hosting" }).click();
    await f.page.getByText("This tab is hosting.", { exact: true }).waitFor();
    expect(f.state.uploads).toBe(0);
    expect(f.copied).toEqual(new Set(f.built.files.keys()));
    expect(f.state.workers).toBe(1);
    await f.page.getByRole("button", { name: "stop", exact: true }).click();
    await f.page.getByText("No host is serving the site right now.", { exact: true }).waitFor();
    await f.page.getByText("7 requests handled", { exact: true }).waitFor();
    expect(f.errors).toEqual([]);
  } finally {
    await f.close();
  }
});
