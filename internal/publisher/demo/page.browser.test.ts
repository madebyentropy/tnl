import { readFile } from "node:fs/promises";
import { build } from "esbuild";
import { chromium, type Browser, type Page, type WebSocketRoute } from "playwright";
import { afterAll, beforeAll, expect, test } from "vitest";

let browser: Browser;
let script: string;
beforeAll(async () => {
  browser = await chromium.launch({ channel: "chrome" });
  const built = await build({
    entryPoints: [new URL("./ingress.ts", import.meta.url).pathname],
    bundle: true,
    minify: true,
    target: "es2022",
    format: "iife",
    write: false,
  });
  const output = built.outputFiles[0];
  if (output === undefined) throw new Error("missing demo script");
  script = output.text;
});
afterAll(async () => {
  await browser?.close();
});

async function demoPage(bootstrap?: () => void) {
  const html = await readFile(new URL("./page.html", import.meta.url), "utf8");
  return html.replace(
    "<!-- ingress measurement -->",
    () => `<script>${bootstrap ? `(${bootstrap.toString()})();` : ""}${script}</script>`,
  );
}

function measurementProtocol() {
  // the mock cannot negotiate subprotocols; real negotiation has its own
  // ingress RTT integration suite.
  const Socket = WebSocket;
  window.WebSocket = class extends Socket {
    constructor(url: string | URL, protocols?: string | string[]) {
      super(url, protocols);
      Object.defineProperty(this, "protocol", {
        value: typeof protocols === "string" ? protocols : (protocols?.[0] ?? ""),
      });
      this.addEventListener("close", () => {
        const data = document.documentElement.dataset;
        data.closedProbes = String(Number(data.closedProbes ?? 0) + 1);
      });
    }
  };
}

test.each([320, 390, 480, 481, 768, 1440])(
  "fills the diagram width without overflowing publisher values at %ipx",
  async (width) => {
    const html = await demoPage();
    const page = await browser.newPage({ viewport: { width, height: 1000 } });
    try {
      await page.route("http://demo.test/**", async (route) => {
        if (new URL(route.request().url()).pathname === "/") {
          await route.fulfill({ contentType: "text/html", body: html });
          return;
        }
        await route.fulfill({
          json: {
            public_url: "https://demo.mirage-flare.tnl.dev",
            publisher_label: "aws:us-west-1",
            request_count: 65,
            generated_at: "2026-12-06T01:00:00.123456789Z",
          },
        });
      });
      await page.goto("http://demo.test/");
      await expect.poll(() => page.locator("#publisher-label").textContent()).toBe("aws:us-west-1");
      expect(await page.locator("#browser-ingress").textContent()).toBe("https · RTT -- ms");
      expect(
        await page.locator("#network-diagram [title], #network-diagram [role=tooltip]").count(),
      ).toBe(0);
      expect(await page.locator("#network-diagram").textContent()).not.toContain("ping over HTTPS");
      const hopStyles = await page.evaluate(() =>
        ["browser-ingress", "to-publisher-hops", "from-publisher-hops"].map((id) => {
          const node = document.getElementById(id);
          if (!node) throw new Error("hop label is missing");
          const style = getComputedStyle(node);
          return [style.color, style.fontSize, style.lineHeight];
        }),
      );
      expect(hopStyles[0]).toEqual(hopStyles[1]);
      expect(hopStyles[1]).toEqual(hopStyles[2]);
      const connectors = await page.locator("#network-diagram > pre").evaluateAll((nodes) =>
        nodes.map((node) => {
          const first = node.firstChild;
          const last = node.lastChild;
          if (!(first instanceof Text) || !(last instanceof Text))
            throw new Error("connector markers are missing");
          const left = (text: Text, index: number) => {
            const range = document.createRange();
            range.setStart(text, index);
            range.setEnd(text, index + 1);
            return range.getBoundingClientRect().left;
          };
          const style = getComputedStyle(node);
          return {
            pipe: left(first, first.data.indexOf("|")),
            arrow: left(last, last.data.lastIndexOf("v")),
            fontSize: style.fontSize,
            color: style.color,
          };
        }),
      );
      expect(connectors).toHaveLength(2);
      const markers = connectors.flatMap(({ pipe, arrow }) => [pipe, arrow]);
      expect(Math.max(...markers) - Math.min(...markers)).toBeLessThan(0.5);
      expect(new Set(connectors.map(({ fontSize, color }) => `${fontSize}/${color}`)).size).toBe(1);
      const nodeLefts = await page.evaluate(() => {
        const browser = document.getElementById("browser-label");
        const url = document.getElementById("public-url");
        const ingress = document.getElementById("ingress-region")?.parentElement;
        const direction = document.getElementById("to-publisher")?.parentElement;
        return [browser, url, ingress, direction].map((node) => {
          if (!node) throw new Error("path node is missing");
          return node.getBoundingClientRect().left;
        });
      });
      expect(Math.max(...nodeLefts) - Math.min(...nodeLefts)).toBeLessThan(0.5);
      const expectFilled = async () => {
        const bounds = await page.locator(".computer").evaluate((publisher) => {
          const diagram = publisher.parentElement;
          if (!diagram) throw new Error("publisher diagram is missing");
          const style = getComputedStyle(diagram);
          return {
            width: publisher.getBoundingClientRect().width,
            available:
              diagram.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight),
            overflow: publisher.scrollWidth > publisher.clientWidth,
          };
        });
        expect(Math.abs(bounds.width - bounds.available)).toBeLessThan(1);
        expect(bounds.overflow).toBe(false);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
          true,
        );
      };
      await expectFilled();
      await page.getByRole("button", { name: "ping", exact: true }).click();
      await expect.poll(() => page.getByRole("status").textContent()).toBe("pong");
      expect(await page.locator("#generated-at").textContent()).toBe("01:00:00.123 UTC");
      await expectFilled();
    } finally {
      await page.close();
    }
  },
);

test.each([320, 390, 1440])(
  "shows loading without greying out the ping button at %ipx",
  async (width) => {
    const html = await demoPage();
    const state = Promise.withResolvers<void>();
    const ping = Promise.withResolvers<void>();
    const page = await browser.newPage({ viewport: { width, height: 1000 } });
    const fontRequests: string[] = [];
    let pingRequests = 0;
    page.on("request", (request) => {
      if (request.resourceType() === "font") fontRequests.push(request.url());
    });
    try {
      await page.route("http://demo.test/**", async (route) => {
        const path = new URL(route.request().url()).pathname;
        if (path === "/") {
          await route.fulfill({ contentType: "text/html", body: html });
          return;
        }
        if (path === "/state") await state.promise;
        if (path === "/ping") {
          pingRequests++;
          await ping.promise;
        }
        await route.fulfill({
          json: {
            public_url: "https://demo.example.test",
            request_count: pingRequests,
            generated_at: "2026-12-01T12:00:00Z",
          },
        });
      });
      await page.goto("http://demo.test/");
      const button = page.locator("#ping");
      expect(await button.textContent()).toBe("connecting...");
      expect(await button.isDisabled()).toBe(true);
      expect(await button.getAttribute("aria-busy")).toBe("true");
      const initialStyle = await button.evaluate((node) => {
        const style = getComputedStyle(node);
        return [style.color, style.borderColor, style.backgroundColor];
      });
      expect(initialStyle).toEqual(["rgb(255, 255, 255)", "rgb(82, 82, 82)", "rgb(36, 36, 36)"]);
      state.resolve();
      await expect.poll(() => button.textContent()).toBe("ping");
      await button.click();
      await expect.poll(() => button.textContent()).toBe("pinging...");
      expect(await button.isDisabled()).toBe(true);
      expect(await button.getAttribute("aria-busy")).toBe("true");
      await expect
        .poll(() =>
          button.evaluate((node) => {
            const style = getComputedStyle(node);
            return [style.color, style.borderColor, style.backgroundColor];
          }),
        )
        .toEqual(initialStyle);
      await button.evaluate((node: HTMLButtonElement) => node.click());
      expect(pingRequests).toBe(1);
      ping.resolve();
      await expect.poll(() => page.getByRole("status").textContent()).toBe("pong");
      expect(await button.textContent()).toBe("ping");
      expect(await button.isDisabled()).toBe(false);
      expect(await button.getAttribute("aria-busy")).toBe("false");
      expect(
        await page.locator("header svg").evaluate((node) => node.getBoundingClientRect().width),
      ).toBe(16);
      const headerCenters = await page.locator("header").evaluate((header) =>
        ["h1", "a span", "a svg"].map((selector) => {
          const node = header.querySelector(selector);
          if (!node) throw new Error(`missing header element: ${selector}`);
          const bounds = node.getBoundingClientRect();
          return bounds.top + bounds.height / 2;
        }),
      );
      expect(Math.max(...headerCenters) - Math.min(...headerCenters)).toBeLessThan(1);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
        true,
      );
      expect(await page.evaluate(() => document.fonts.size)).toBe(0);
      expect(fontRequests).toEqual([]);
    } finally {
      state.resolve();
      ping.resolve();
      await page.close();
    }
  },
);

test.each(["failure", "not ready"])("can retry after startup is %s", async (kind) => {
  const html = await demoPage();
  const page = await browser.newPage();
  let stateRequests = 0;
  try {
    await page.route("http://demo.test/**", async (route) => {
      if (new URL(route.request().url()).pathname === "/") {
        await route.fulfill({ contentType: "text/html", body: html });
        return;
      }
      stateRequests++;
      if (kind === "failure" && stateRequests === 1) {
        await route.fulfill({ status: 503 });
        return;
      }
      await route.fulfill({
        json: {
          public_url: stateRequests === 1 ? "" : "https://demo.example.test",
          request_count: 0,
        },
      });
    });
    await page.goto("http://demo.test/");
    await page.getByRole("button", { name: "retry", exact: true }).click();
    await expect.poll(() => page.locator("#ping").textContent()).toBe("ping");
    expect(await page.locator("#ping").isDisabled()).toBe(false);
    expect(stateRequests).toBe(2);
  } finally {
    await page.close();
  }
});

test("updates compact hop labels and clears unavailable observations", async () => {
  const html = await demoPage();
  const page = await browser.newPage({ viewport: { width: 320, height: 1000 } });
  let count = 0;
  try {
    await page.route("http://demo.test/**", async (route) => {
      const pathname = new URL(route.request().url()).pathname;
      if (pathname === "/") {
        await route.fulfill({ contentType: "text/html", body: html });
        return;
      }
      if (pathname === "/ping") count++;
      await route.fulfill({
        json: {
          public_url: "https://demo.example.test",
          request_count: count,
          generated_at: "2026-12-01T12:00:00Z",
          publisher_label: "chase-mac.local",
          ...(count === 2
            ? {}
            : {
                network_path: {
                  access_path: count === 0 ? "public" : "connector",
                  ingress_region: "aws:us-east-1",
                  ingress_id: "<img src=x onerror=alert(1)>",
                  ingress_run_id: "ir-east",
                  service_run_id: "srun-demo",
                  visitor_connection_id: "vc-" + count,
                  publisher_rtt_ms: 12.3,
                  publisher_rtt_observed_at: new Date(Date.now() - 1_000).toISOString(),
                  to_publisher: {
                    delivery: count === 0 ? "relay" : "direct",
                    observed_at: new Date(Date.now() - 1_000).toISOString(),
                    relay_region: "aws:us-west-1",
                    connection_slot: 0,
                    connection_assignment_revision: "17",
                    publisher_connection_id: "pc-to",
                    ingress_relay_transport: "quic",
                    relay_publisher_transport: "wss",
                    relay_publisher_rtt_ms: 4.5,
                    relay_publisher_rtt_observed_at: new Date(Date.now() - 1_000).toISOString(),
                  },
                  from_publisher: {
                    delivery: count === 0 ? "direct" : "relay",
                    observed_at: new Date(Date.now() - 1_000).toISOString(),
                    relay_region: "aws:us-east-1",
                    connection_slot: 1,
                    connection_assignment_revision: "19",
                    publisher_connection_id: "pc-from",
                    connector_relay_transport: "wss",
                    relay_publisher_transport: "quic",
                    relay_publisher_rtt_ms: 6.5,
                    relay_publisher_rtt_observed_at: new Date(Date.now() - 1_000).toISOString(),
                  },
                },
              }),
        },
      });
    });
    await page.goto("http://demo.test/");
    const path = page.locator("#network-diagram");
    expect(await path.textContent()).toContain("your browser");
    await expect.poll(() => path.textContent()).toContain("relay (aws:us-west-1)");
    expect(await path.textContent()).toContain("ingress (aws:us-east-1)");
    expect(await path.textContent()).toContain("publisher (chase-mac.local)");
    expect(await path.textContent()).toContain("access: public");
    expect(await path.textContent()).toContain("to publisher: relay");
    expect(await path.textContent()).toContain("from publisher: direct");
    expect(await path.textContent()).toContain("end-to-end RTT: 12.3 ms");
    expect(await path.textContent()).toContain("relay (aws:us-west-1) · slot 0");
    expect(await path.textContent()).toContain("relay–publisher: wss · RTT 4.5 ms");
    expect(await page.locator("#from-publisher-hops").textContent()).toBe("");
    expect(await path.textContent()).toContain("quic · RTT -- ms");
    expect(await path.textContent()).not.toContain("<->");
    expect(await path.textContent()).not.toContain("publisher computer");
    expect(await path.textContent()).not.toContain("tnl -> local demo");
    expect(await page.locator("#feedback-guide").count()).toBe(0);
    expect(await path.textContent()).not.toContain("vc-0");
    expect(await page.locator("#publisher-label").textContent()).toBe("chase-mac.local");
    expect(
      await page.locator(".computer-label").evaluate((node) => getComputedStyle(node).color),
    ).toBe(
      await page.locator(".diagram figcaption").evaluate((node) => getComputedStyle(node).color),
    );
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.getByRole("button", { name: "ping", exact: true }).click();
    await expect.poll(() => page.locator("#from-publisher").textContent()).toBe("relay");
    expect(await path.textContent()).toContain("access: connector");
    expect(await page.locator("#ingress-node").isHidden()).toBe(true);
    expect(await page.locator("#to-publisher-hops").textContent()).toBe("");
    expect(await path.textContent()).toContain("relay (aws:us-east-1)");
    expect(await path.textContent()).toContain("relay–publisher: quic · RTT 6.5 ms");
    expect(await path.textContent()).toContain("connector–relay: wss · RTT -- ms");
    expect(await path.textContent()).toContain("wss · RTT -- ms");
    await page.getByRole("button", { name: "ping", exact: true }).click();
    await expect.poll(() => page.locator("#from-publisher").textContent()).toBe("unknown");
    expect(await path.textContent()).toContain("ingress (--)");
    expect(await page.locator("#to-publisher").textContent()).toBe("unknown");
    expect(await page.locator("#publisher-rtt").textContent()).toBe("--");
    expect(await page.locator("#from-publisher-hops").textContent()).toBe("");
  } finally {
    await page.close();
  }
});

test.each(["match", "other ingress", "restarted", "missing", "stale", "failed"])(
  "fills only the browser's matching fresh ingress measurement: %s",
  async (kind) => {
    // Playwright's mock does not negotiate subprotocols. real TLS/WebSocket
    // negotiation is covered by go:test:integration:ingress-rtt.
    const html = await demoPage(measurementProtocol);
    const page = await browser.newPage();
    const run = `ir_${"a".repeat(22)}`;
    let closed = 0;
    let pings = 0;
    const diagnostics: string[] = [];
    page.on("pageerror", (error) => diagnostics.push(String(error)));
    page.on("console", (message) => {
      if (message.type() === "error") diagnostics.push(message.text());
    });
    try {
      await page.clock.install();
      await page.route("https://control.measure.test/v1/discovery", (route) =>
        route.fulfill({
          headers: { "Access-Control-Allow-Origin": "*" },
          json: { ingress_entrypoints: [{ url: "https://ingress.measure.test", region: null }] },
        }),
      );
      await page.routeWebSocket("wss://ingress.measure.test/tnl/v1/ingress", (socket) => {
        let acknowledged = false;
        socket.onClose(() => {
          if (acknowledged) return;
          acknowledged = true;
          closed++;
          socket.close();
        });
        if (kind === "failed") {
          socket.close();
          return;
        }
        socket.send(
          JSON.stringify({
            schema: 1,
            ingress_id: "ingress-east",
            ingress_run_id: run,
            region: null,
            rtt_ms: 21.25,
            measured_at: new Date(Date.now() - (kind === "stale" ? 20_000 : 0)).toISOString(),
          }),
        );
      });
      await page.route("http://demo.test/**", async (route) => {
        const path = new URL(route.request().url()).pathname;
        if (path === "/") {
          await route.fulfill({ contentType: "text/html", body: html });
          return;
        }
        if (path === "/ping") pings++;
        await route.fulfill({
          json: {
            control_url: "https://control.measure.test",
            public_url: "https://demo.example.test",
            request_count: pings,
            generated_at: "2026-12-01T12:00:00Z",
            network_path:
              kind === "missing" || pings > 0
                ? {}
                : {
                    ingress_id: kind === "other ingress" ? "ingress-west" : "ingress-east",
                    ingress_run_id: kind === "restarted" ? `ir_${"b".repeat(22)}` : run,
                  },
          },
        });
      });
      await page.goto("http://demo.test/");
      const label = page.locator("#browser-ingress");
      await expect.poll(() => page.locator("#ping").textContent()).toBe("ping");
      if (kind === "match") {
        await expect
          .poll(async () => [await label.textContent(), diagnostics])
          .toEqual(["https · RTT 21.3 ms", []]);
        await expect.poll(() => closed).toBe(1);
        await page.clock.fastForward(15_001);
        await expect.poll(() => label.textContent()).toBe("https · RTT -- ms");
      } else {
        if (kind !== "missing") await expect.poll(() => closed).toBe(1);
        expect(await label.textContent()).toBe("https · RTT -- ms");
      }
      expect(await page.locator("#request-count").textContent()).toBe("0");
      await page.getByRole("button", { name: "ping", exact: true }).click();
      await expect.poll(() => page.getByRole("status").textContent()).toBe("pong");
      expect(await label.textContent()).toBe("https · RTT -- ms");
      expect(pings).toBe(1);
    } finally {
      await page.close();
    }
  },
);

async function measurementPage() {
  const html = await demoPage(measurementProtocol);
  const page = await browser.newPage();
  const state = {
    control_url: "https://control.measure.test",
    public_url: "https://demo.example.test",
    request_count: 0,
    generated_at: "2026-12-01T12:00:00Z",
    network_path: {
      ingress_id: "ingress-east",
      ingress_run_id: `ir_${"a".repeat(22)}`,
    },
  };
  const probes: { socket: WebSocketRoute; closing: boolean; holdClose: boolean }[] = [];
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const closed = async () => Number(await page.locator("html").getAttribute("data-closed-probes"));
  await page.clock.install();
  await page.route(/https:\/\/control\.(measure|other)\.test\/v1\/discovery/, (route) =>
    route.fulfill({
      headers: { "Access-Control-Allow-Origin": "*" },
      json: { ingress_entrypoints: [{ url: "https://ingress.measure.test", region: null }] },
    }),
  );
  await page.routeWebSocket("wss://ingress.measure.test/tnl/v1/ingress", (socket) => {
    const probe = { socket, closing: false, holdClose: false };
    probes.push(probe);
    socket.onClose(() => {
      probe.closing = true;
      if (!probe.holdClose) socket.close();
    });
  });
  await page.route("http://demo.test/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/") return route.fulfill({ contentType: "text/html", body: html });
    if (path === "/ping") state.request_count++;
    return route.fulfill({ json: state });
  });
  await page.goto("http://demo.test/");
  const label = page.locator("#browser-ingress");
  const ping = async () => {
    await page.getByRole("button", { name: "ping", exact: true }).click();
    await expect.poll(() => page.getByRole("status").textContent()).toBe("pong");
  };
  const probe = (index: number) => {
    const result = probes[index];
    if (result === undefined) throw new Error(`measurement ${index} has not started`);
    return result;
  };
  const answer = async (index: number, rtt: number, ingressId = state.network_path.ingress_id) => {
    await expect.poll(() => probes.length).toBe(index + 1);
    probe(index).socket.send(
      JSON.stringify({
        schema: 1,
        ingress_id: ingressId,
        ingress_run_id: state.network_path.ingress_run_id,
        region: null,
        rtt_ms: rtt,
        measured_at: await page.evaluate(() => new Date().toISOString()),
      }),
    );
    await expect.poll(closed).toBe(index + 1);
  };
  return { page, state, probes, probe, errors, label, ping, answer, closed };
}

async function visibility(page: Page, kind: "tab" | "page cache", visible: boolean) {
  await page.evaluate(
    ({ kind, visible }) => {
      if (kind === "tab") {
        Object.defineProperty(document, "hidden", { configurable: true, value: !visible });
        Object.defineProperty(document, "visibilityState", {
          configurable: true,
          value: visible ? "visible" : "hidden",
        });
        document.dispatchEvent(new Event("visibilitychange"));
      } else {
        window.dispatchEvent(
          new PageTransitionEvent(visible ? "pageshow" : "pagehide", { persisted: true }),
        );
      }
    },
    { kind, visible },
  );
}

test.each(["visible", "tab", "page cache"] as const)(
  "expires idle native path facts while %s without requesting state or pinging",
  async (kind) => {
    const html = await demoPage();
    const page = await browser.newPage();
    let requests = 0;
    try {
      await page.clock.install();
      const now = await page.evaluate(() => Date.now());
      await page.route("http://demo.test/**", (route) => {
        if (new URL(route.request().url()).pathname === "/")
          return route.fulfill({ contentType: "text/html", body: html });
        requests++;
        return route.fulfill({
          json: {
            public_url: "https://demo.example.test",
            request_count: 0,
            network_path: {
              access_path: "public",
              ingress_region: "aws:us-east-1",
              publisher_rtt_ms: 12,
              publisher_rtt_observed_at: new Date(now - 59_000).toISOString(),
              to_publisher: {
                delivery: "relay",
                observed_at: new Date(now - 55_000).toISOString(),
                relay_region: "aws:us-west-1",
                ingress_relay_transport: "quic",
                ingress_relay_rtt_ms: 3,
                ingress_relay_rtt_observed_at: new Date(now - 59_000).toISOString(),
              },
              from_publisher: {
                delivery: "direct",
                observed_at: new Date(now - 55_000).toISOString(),
              },
            },
          },
        });
      });
      await page.goto("http://demo.test/");
      await expect.poll(() => page.locator("#publisher-rtt").textContent()).toBe("12.0");
      expect(await page.locator("#to-publisher").textContent()).toBe("relay");
      if (kind === "visible") {
        await page.clock.fastForward(2_001);
        expect(await page.locator("#publisher-rtt").textContent()).toBe("--");
        expect(await page.locator("#to-publisher-hops").textContent()).toContain("RTT -- ms");
        expect(await page.locator("#to-publisher").textContent()).toBe("relay");
        await page.clock.fastForward(4_000);
      } else {
        await visibility(page, kind, false);
        await page.clock.fastForward(6_001);
        await visibility(page, kind, true);
      }
      expect(await page.locator("#to-publisher").textContent()).toBe("unknown");
      expect(await page.locator("#from-publisher").textContent()).toBe("unknown");
      expect(await page.locator("#publisher-rtt").textContent()).toBe("--");
      expect(await page.locator("#to-publisher-hops").textContent()).toBe("");
      expect(await page.locator("#request-count").textContent()).toBe("0");
      expect(requests).toBe(1);
    } finally {
      await page.close();
    }
  },
);

test("renews visible RTT after expiry without measuring on every ping", async () => {
  const f = await measurementPage();
  try {
    await f.answer(0, 21.25);
    await expect.poll(() => f.label.textContent()).toBe("https · RTT 21.3 ms");
    for (let i = 0; i < 6; i++) await f.ping();
    expect(f.probes).toHaveLength(1);
    expect(f.state.request_count).toBe(6);
    await f.page.clock.fastForward(15_001);
    await expect.poll(() => f.probes.length).toBe(2);
    expect(await f.label.textContent()).toBe("https · RTT -- ms");
    await f.answer(1, 12.5);
    await expect.poll(() => f.label.textContent()).toBe("https · RTT 12.5 ms");
    expect(f.state.request_count).toBe(6);
    expect(f.errors).toEqual([]);
  } finally {
    await f.page.close();
  }
});

test.each(["tab", "page cache"] as const)(
  "refreshes expired RTT on return from %s",
  async (kind) => {
    const f = await measurementPage();
    try {
      await f.answer(0, 21.25);
      await visibility(f.page, kind, false);
      await f.page.clock.fastForward(60_000);
      expect(f.probes).toHaveLength(1);
      await visibility(f.page, kind, true);
      await expect.poll(() => f.probes.length).toBe(2);
      expect(await f.label.textContent()).toBe("https · RTT -- ms");
      await f.answer(1, 11.5);
      await expect.poll(() => f.label.textContent()).toBe("https · RTT 11.5 ms");
      expect(f.state.request_count).toBe(0);
      expect(f.errors).toEqual([]);
    } finally {
      await f.page.close();
    }
  },
);

test.each(["tab", "page cache"] as const)(
  "joins an interrupted probe before restarting on return from %s",
  async (kind) => {
    const f = await measurementPage();
    try {
      await expect.poll(() => f.probes.length).toBe(1);
      f.probe(0).holdClose = true;
      await visibility(f.page, kind, false);
      await expect.poll(() => f.probe(0).closing).toBe(true);
      await visibility(f.page, kind, true);
      await f.ping();
      expect(f.probes).toHaveLength(1);
      expect(await f.closed()).toBe(0);
      expect(await f.label.textContent()).toBe("https · RTT -- ms");
      f.probe(0).socket.close();
      await f.answer(1, 13.5);
      await expect.poll(() => f.label.textContent()).toBe("https · RTT 13.5 ms");
      expect(f.errors).toEqual([]);
    } finally {
      await f.page.close();
    }
  },
);

test.each(["failed", "mismatched"] as const)(
  "bounds retries after a %s probe and recovers without a click",
  async (kind) => {
    const f = await measurementPage();
    try {
      await expect.poll(() => f.probes.length).toBe(1);
      if (kind === "failed") f.probe(0).socket.close();
      else await f.answer(0, 21.25, "ingress-west");
      await expect.poll(f.closed).toBe(1);
      for (let i = 0; i < 3; i++) await f.ping();
      expect(f.probes).toHaveLength(1);
      expect(await f.label.textContent()).toBe("https · RTT -- ms");
      await f.page.clock.fastForward(15_001);
      await f.answer(1, 14.5);
      await expect.poll(() => f.label.textContent()).toBe("https · RTT 14.5 ms");
      expect(f.errors).toEqual([]);
    } finally {
      await f.page.close();
    }
  },
);

test.each(["control", "ingress", "run"] as const)(
  "replaces an active probe when its %s changes",
  async (kind) => {
    const f = await measurementPage();
    try {
      await expect.poll(() => f.probes.length).toBe(1);
      f.probe(0).holdClose = true;
      if (kind === "control") f.state.control_url = "https://control.other.test";
      if (kind === "ingress") f.state.network_path.ingress_id = "ingress-west";
      if (kind === "run") f.state.network_path.ingress_run_id = `ir_${"b".repeat(22)}`;
      await f.ping();
      await expect.poll(() => f.probe(0).closing).toBe(true);
      expect(f.probes).toHaveLength(1);
      expect(await f.label.textContent()).toBe("https · RTT -- ms");
      f.probe(0).socket.close();
      await f.answer(1, 15.5);
      await expect.poll(() => f.label.textContent()).toBe("https · RTT 15.5 ms");
      expect(f.errors).toEqual([]);
    } finally {
      await f.page.close();
    }
  },
);
