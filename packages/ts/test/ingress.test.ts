import { describe, expect, test, vi } from "vitest";
import { readFileSync } from "node:fs";
import { TnlError } from "../src/errors.js";
import {
  createIngress,
  type IngressProbeSocket,
  type IngressProbeConnection,
  type IngressFetch,
} from "../src/internal/ingress.js";
import { createCloudflareIngress } from "../src/internal/ingress_cloudflare.js";

const run = `ir_${"a".repeat(22)}`;
const wireFixture = readFileSync(
  new URL("../../../pkg/protocol/ingressv1/testdata/measurement.json", import.meta.url),
  "utf8",
);
const payload = (rtt = 12) =>
  JSON.stringify({
    schema: 1,
    ingress_id: "ingress-test",
    ingress_run_id: run,
    region: "aws:us-west-1",
    rtt_ms: rtt,
    measured_at: new Date().toISOString(),
  });
const origins = (count = 1) =>
  Array.from({ length: count }, (_, i) => `https://ingress-${i}.example.test`);
const facts = (urls: string[]) =>
  Response.json({
    ingress_entrypoints: urls.map((url) => ({ url, region: null })),
  });

class ProbeSocket extends EventTarget implements IngressProbeSocket {
  readyState = 0;
  closeCalls = 0;
  holdClose = false;
  accepted = false;
  value: unknown = payload();
  whenClosed: (() => void) | undefined;
  close() {
    this.closeCalls++;
    this.readyState = 2;
    if (!this.holdClose) this.finishClose();
  }
  finishClose() {
    this.readyState = 3;
    this.whenClosed?.();
    this.dispatchEvent(new Event("close"));
  }
  accept() {
    this.accepted = true;
    this.readyState = 1;
    this.dispatchEvent(new Event("open"));
    if (this.value !== undefined)
      queueMicrotask(() => this.dispatchEvent(new MessageEvent("message", { data: this.value })));
  }
}

function fixture(
  urls = origins(),
  values: unknown[] = urls.map((_, i) => payload(urls.length - i)),
) {
  const sockets: ProbeSocket[] = [];
  let active = 0;
  let peak = 0;
  const open = vi.fn<(url: string, signal: AbortSignal) => Promise<IngressProbeConnection>>(
    async () => {
      const socket = new ProbeSocket();
      socket.value = values[sockets.length];
      sockets.push(socket);
      active++;
      peak = Math.max(peak, active);
      socket.whenClosed = () => {
        active--;
      };
      return { socket, subprotocol: () => "tnl-ingress-v1", start: () => socket.accept() };
    },
  );
  const fetchDiscovery = vi.fn<IngressFetch>(async () => facts(urls));
  return {
    measure: createIngress(open, fetchDiscovery),
    open,
    fetchDiscovery,
    sockets,
    peak: () => peak,
    active: () => active,
  };
}

describe("ingress measurement", () => {
  test("accepts the shared ingress protocol fixture", async () => {
    const value = wireFixture.replace(
      /"measured_at"\s*:\s*"[^"]+"/,
      `"measured_at":"${new Date().toISOString()}"`,
    );
    await expect(fixture(origins(), [value]).measure()).resolves.toMatchObject({
      ingressId: "ingress-fixture",
      ingressRunId: run,
      rttMs: 12.5,
    });
  });
  test("uses only discovery origins, ranks successful medians, and closes every candidate", async () => {
    const urls = origins(16);
    const f = fixture(urls);
    const result = await f.measure();
    expect(result).toEqual({
      url: urls[15],
      rttMs: 1,
      region: "aws:us-west-1",
      ingressId: "ingress-test",
      ingressRunId: run,
      measuredAt: expect.any(String),
    });
    expect(Object.isFrozen(result)).toBe(true);
    expect(f.open.mock.calls).toHaveLength(16);
    expect(f.peak()).toBeLessThanOrEqual(4);
    expect(f.active()).toBe(0);
    expect(f.sockets.every((socket) => socket.readyState === 3 && socket.closeCalls === 1)).toBe(
      true,
    );
    expect(f.fetchDiscovery).toHaveBeenCalledWith(
      "https://control.tnl.dev/v1/discovery",
      expect.objectContaining({
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        signal: expect.any(AbortSignal),
      }),
    );
    expect(f.open).toHaveBeenCalledWith(
      "wss://ingress-0.example.test/tnl/v1/ingress",
      expect.any(AbortSignal),
    );
  });

  test("uses an explicit self-hosted control origin and preserves the advertised port", async () => {
    const f = fixture(["https://ingress.example.test:8443"]);
    await expect(
      f.measure({ controlUrl: "https://control.example.test:9443" }),
    ).resolves.toMatchObject({ url: "https://ingress.example.test:8443" });
    expect(f.fetchDiscovery.mock.calls[0]?.[0]).toBe(
      "https://control.example.test:9443/v1/discovery",
    );
    expect(f.open.mock.calls[0]?.[0]).toBe("wss://ingress.example.test:8443/tnl/v1/ingress");
  });

  test("does not infer a hostname or read the retired discovery field", async () => {
    const open = vi.fn();
    for (const discovery of [
      {},
      { regional_relays: [{ relay_address: "relay.example.test:443" }] },
    ]) {
      const measure = createIngress(open, async () => Response.json(discovery));
      await expect(measure()).rejects.toMatchObject({ code: "sdk.ingress_unavailable" });
    }
    expect(open).not.toHaveBeenCalled();
  });

  test.each([
    "http://ingress.example.test",
    "https://user:secret@ingress.example.test",
    "https://ingress.example.test/",
    "https://ingress.example.test/path",
    "https://ingress.example.test?x=1",
    "https://ingress.example.test#x",
    "https://127.0.0.1",
    "https://INGRESS.example.test",
    "https://ingress.example.test:0",
  ])("rejects an invalid advertised origin without opening it: %s", async (url) => {
    const f = fixture([url]);
    await expect(f.measure()).rejects.toMatchObject({ code: "sdk.ingress_unavailable" });
    expect(f.open).not.toHaveBeenCalled();
  });

  test("deduplicates origins and gives equal medians a stable URL order", async () => {
    const f = fixture(
      ["https://z.example.test", "https://a.example.test", "https://a.example.test"],
      [payload(), payload()],
    );
    await expect(f.measure()).resolves.toMatchObject({ url: "https://a.example.test" });
    expect(f.open).toHaveBeenCalledTimes(2);
  });

  test("a failed candidate does not erase a successful measurement", async () => {
    const f = fixture(origins(2), ["invalid JSON", payload(10)]);
    await expect(f.measure()).resolves.toMatchObject({ url: origins(2)[1], rttMs: 10 });
    expect(f.active()).toBe(0);
  });

  test.each([
    "invalid JSON",
    new Uint8Array([1, 2, 3]),
    "x".repeat(4097),
    payload().replace('"schema":1', '"schema":2'),
    payload().replace('"rtt_ms":12', '"rtt_ms":0'),
    payload().replace('"rtt_ms":12', '"rtt_ms":2001'),
    payload().replace(run, "old-run"),
    payload().replace(/"measured_at":"[^"]+"/, '"measured_at":"2000-01-01T00:00:00Z"'),
  ])("rejects an invalid measurement and closes its socket (%#)", async (value) => {
    const f = fixture(origins(), [value]);
    await expect(f.measure()).rejects.toMatchObject({ code: "sdk.ingress_unavailable" });
    expect(f.active()).toBe(0);
  });

  test("cancellation joins all active candidates before rejecting and starts no queued work", async () => {
    const f = fixture(origins(16), Array(16).fill(undefined));
    const controller = new AbortController();
    const stopped = new Error("caller stopped");
    const measured = f.measure({ signal: controller.signal });
    const rejected = expect(measured).rejects.toBe(stopped);
    await vi.waitFor(() => expect(f.open).toHaveBeenCalledTimes(4));
    controller.abort(stopped);
    await rejected;
    expect(f.active()).toBe(0);
    expect(f.open).toHaveBeenCalledTimes(4);
  });

  test("stalled candidates leave time for a healthy queued origin", async () => {
    const f = fixture(origins(5), [undefined, undefined, undefined, undefined, payload()]);
    const result = await f.measure();
    expect(result.url).toBe(origins(5)[4]);
    expect(f.open).toHaveBeenCalledTimes(5);
    expect(f.peak()).toBe(4);
    expect(f.active()).toBe(0);
  }, 12_000);

  test("failed closure stops admission instead of replacing occupied slots", async () => {
    vi.useFakeTimers();
    try {
      const f = fixture(origins(16));
      // hold closure before delivery so each of the four slots stays occupied.
      f.open.mockImplementation(async () => {
        const socket = new ProbeSocket();
        socket.holdClose = true;
        f.sockets.push(socket);
        return { socket, subprotocol: () => "tnl-ingress-v1", start: () => socket.accept() };
      });
      const failed = expect(f.measure()).rejects.toMatchObject({ code: "sdk.cleanup_failed" });
      await vi.advanceTimersByTimeAsync(2001);
      await failed;
      expect(f.open).toHaveBeenCalledTimes(4);
      for (const socket of f.sockets) socket.finishClose();
    } finally {
      vi.useRealTimers();
    }
  });

  test("waits for the close event, not just a close request", async () => {
    const socket = new ProbeSocket();
    socket.holdClose = true;
    const measure = createIngress(
      async () => ({ socket, subprotocol: () => "tnl-ingress-v1", start: () => socket.accept() }),
      async () => facts(origins()),
    );
    let returned = false;
    const result = measure().then((value) => {
      returned = true;
      return value;
    });
    await vi.waitFor(() => expect(socket.closeCalls).toBe(1));
    expect(returned).toBe(false);
    socket.finishClose();
    await expect(result).resolves.toMatchObject({ ingressRunId: run });
    expect(socket.readyState).toBe(3);
  });

  test("a post-result transport error still waits for confirmed closure", async () => {
    const socket = new ProbeSocket();
    socket.holdClose = true;
    const measure = createIngress(
      async () => ({ socket, subprotocol: () => "tnl-ingress-v1", start: () => socket.accept() }),
      async () => facts(origins()),
    );
    let finished = false;
    const result = measure().finally(() => {
      finished = true;
    });
    await vi.waitFor(() => expect(socket.closeCalls).toBe(1));
    socket.dispatchEvent(new Event("error"));
    await Promise.resolve();
    expect(finished).toBe(false);
    socket.finishClose();
    await expect(result).resolves.toMatchObject({ rttMs: 12 });
  });

  test("a pre-result transport error remains a failed measurement", async () => {
    const socket = new ProbeSocket();
    socket.value = undefined;
    const measure = createIngress(
      async () => ({
        socket,
        subprotocol: () => "tnl-ingress-v1",
        start: () => {
          socket.accept();
          socket.dispatchEvent(new Event("error"));
        },
      }),
      async () => facts(origins()),
    );
    await expect(measure()).rejects.toMatchObject({ code: "sdk.ingress_unavailable" });
    expect(socket.readyState).toBe(3);
  });

  test("does not return a result when its socket fails to close within the cleanup budget", async () => {
    vi.useFakeTimers();
    try {
      const socket = new ProbeSocket();
      socket.holdClose = true;
      const measure = createIngress(
        async () => ({ socket, subprotocol: () => "tnl-ingress-v1", start: () => socket.accept() }),
        async () => facts(origins()),
      );
      const failed = expect(measure()).rejects.toMatchObject({
        code: "sdk.ingress_cleanup_failed",
      });
      await vi.advanceTimersByTimeAsync(2001);
      await failed;
      socket.finishClose();
    } finally {
      vi.useRealTimers();
    }
  });

  test("pre-aborted requests do no discovery or probing", async () => {
    const f = fixture();
    const reason = new Error("stopped before starting");
    await expect(f.measure({ signal: AbortSignal.abort(reason) })).rejects.toBe(reason);
    expect(f.fetchDiscovery).not.toHaveBeenCalled();
    expect(f.open).not.toHaveBeenCalled();
  });

  test("cancellation does not hide an independent close failure", async () => {
    vi.useFakeTimers();
    const socket = new ProbeSocket();
    socket.value = undefined;
    socket.holdClose = true;
    const controller = new AbortController();
    const reason = new Error("stopped");
    try {
      const measure = createIngress(
        async () => ({ socket, subprotocol: () => "tnl-ingress-v1", start: () => socket.accept() }),
        async () => facts(origins()),
      );
      const failed = expect(measure({ signal: controller.signal })).rejects.toMatchObject({
        code: "sdk.cleanup_failed",
        errors: [reason, expect.objectContaining({ code: "sdk.ingress_cleanup_failed" })],
      });
      await vi.advanceTimersByTimeAsync(1);
      controller.abort(reason);
      await vi.advanceTimersByTimeAsync(2001);
      await failed;
      socket.finishClose();
    } finally {
      vi.useRealTimers();
    }
  });

  test("bounds and cancels oversized discovery bodies", async () => {
    const canceled = vi.fn();
    const fetchDiscovery = vi.fn<IngressFetch>(
      async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new Uint8Array(64 * 1024 + 1));
            },
            cancel: canceled,
          }),
        ),
    );
    const open = vi.fn();
    await expect(createIngress(open, fetchDiscovery)()).rejects.toMatchObject({
      code: "sdk.ingress_unavailable",
    });
    expect(canceled).toHaveBeenCalledTimes(1);
    expect(open).not.toHaveBeenCalled();
  });

  test("cancellation cancels a pending discovery body and releases its reader", async () => {
    const canceled = vi.fn();
    const stream = new ReadableStream<Uint8Array>({ cancel: canceled });
    const controller = new AbortController();
    const reason = new Error("stop discovery");
    const open = vi.fn();
    const measure = createIngress(open, async () => new Response(stream));
    const failed = expect(measure({ signal: controller.signal })).rejects.toBe(reason);
    await vi.waitFor(() => expect(stream.locked).toBe(true));
    controller.abort(reason);
    await failed;
    expect(canceled).toHaveBeenCalledTimes(1);
    expect(stream.locked).toBe(false);
    expect(open).not.toHaveBeenCalled();
  });

  test.each(["reject", "stall"])(
    "bounds and retains discovery cleanup failure: %s",
    async (kind) => {
      vi.useFakeTimers();
      const controller = new AbortController();
      const reason = new Error("caller stopped");
      const stream = new ReadableStream<Uint8Array>({
        cancel() {
          if (kind === "reject") throw new Error("independent cleanup failure");
          return new Promise(() => {});
        },
      });
      try {
        const measure = createIngress(vi.fn(), async () => new Response(stream));
        const failed = expect(measure({ signal: controller.signal })).rejects.toMatchObject({
          code: "sdk.cleanup_failed",
          errors: [reason, expect.objectContaining({ code: "sdk.ingress_cleanup_failed" })],
        });
        await vi.advanceTimersByTimeAsync(1);
        controller.abort(reason);
        await vi.advanceTimersByTimeAsync(2001);
        await failed;
        expect(stream.locked).toBe(false);
      } finally {
        vi.useRealTimers();
      }
    },
  );

  test("rejects the wrong WebSocket subprotocol and closes before returning", async () => {
    const socket = new ProbeSocket();
    const measure = createIngress(
      async () => ({ socket, subprotocol: () => "another-protocol", start: () => socket.accept() }),
      async () => facts(origins()),
    );
    await expect(measure()).rejects.toMatchObject({ code: "sdk.ingress_unavailable" });
    expect(socket.readyState).toBe(3);
  });

  test("network errors do not expose server response details", async () => {
    const measure = createIngress(vi.fn(), async () => {
      throw new Error("credential=do-not-show");
    });
    try {
      await measure();
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(TnlError);
      expect(String(error)).not.toContain("do-not-show");
      expect(JSON.stringify(error)).not.toContain("do-not-show");
    }
  });
});

test("Cloudflare measures from an accepted Worker WebSocket without a publisher or WASM", async () => {
  const socket = new ProbeSocket();
  const fetchConnection = vi.fn<IngressFetch>(async (url, init) => {
    if (String(url).endsWith("/v1/discovery")) return facts(origins());
    expect(url).toBe("https://ingress-0.example.test/tnl/v1/ingress");
    expect(init?.headers).toEqual({
      Upgrade: "websocket",
      "Sec-WebSocket-Protocol": "tnl-ingress-v1",
    });
    expect(init?.credentials).toBe("omit");
    expect(init?.redirect).toBe("manual");
    return Object.defineProperties(
      new Response(null, { headers: { "Sec-WebSocket-Protocol": "tnl-ingress-v1" } }),
      {
        status: { value: 101 },
        webSocket: { value: socket },
      },
    );
  });
  const result = await createCloudflareIngress(fetchConnection)();
  expect(result.ingressRunId).toBe(run);
  expect(socket.accepted).toBe(true);
  expect(socket.readyState).toBe(3);
  expect(fetchConnection).toHaveBeenCalledTimes(2);
});
