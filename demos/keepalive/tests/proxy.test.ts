import { expect, it, vi } from "vitest";
import { HOST_PARENT, PEERS_PATH, SHARED_HOST } from "../src/peers/host.ts";
import { createProxy, type ProxyAttemptStart, type ProxyRead } from "../src/edge/proxy.ts";
import { WASM_PATH, WORKER_PATH, digest, parseRelease } from "../src/release.ts";
import { NO_HOST_HEADER } from "../src/network.ts";
import { PATH_CHECK, observePath } from "../src/path.ts";
import { navigationPath } from "../src/path-display.ts";
import type { MeasureIngress } from "../src/edge/path.ts";
import { pathHeaders } from "./path-headers.ts";

const script = "export const version = 1;";
const legacyFontPath = "/unused.woff2";
const aliases = ["a", "b", "c"].map((letter) => `https://p-${letter.repeat(26)}.${HOST_PARENT}`);
const request = (path: string, init?: RequestInit) =>
  new Request(`https://keepthisalive.com${path}`, init);
const responseDiagram = (response: Response) =>
  navigationPath([
    { name: "keepalive", description: response.headers.get("Server-Timing")?.split('"')[1] ?? "" },
  ]);

async function setup(
  measure?: MeasureIngress,
  record?: (sample: ProxyRead) => void,
  start?: (sample: ProxyAttemptStart) => void,
) {
  const files = {
    "/index.html": "<h1>keepalive</h1>",
    "/app.js": script,
    [WORKER_PATH]: "export {};",
    [WASM_PATH]: "fixture",
  };
  const encoder = new TextEncoder();
  const assets = await Promise.all(
    Object.entries(files).map(async ([path, content]) => {
      const bytes = encoder.encode(content);
      return { path, size: bytes.length, sha256: await digest(bytes) };
    }),
  );
  const release = await parseRelease({
    id: await digest(encoder.encode(JSON.stringify(assets))),
    assets,
  });
  const fetchHost = vi.fn<typeof fetch>();
  const report = (origins = aliases, forwardedAge = 0, names: readonly string[] = []) => {
    const now = Date.now();
    const [from, ...changes] = origins.map((origin, index) => ({
      origin,
      name: names[index],
      publisherID: `pub_${String(index).repeat(22)}`,
      runID: `srun_${String(index).repeat(22)}`,
      runNumber: String(index + 1),
      seq: 1,
      reportedAt: now - (index === 0 ? 0 : forwardedAge),
      left: false,
      startingUntil: 0,
      endsAt: now + 120_000,
    }));
    return Response.json({ releaseID: release.id, startedAt: now, from, changes });
  };
  const proxy = createProxy(release, fetchHost, measure, record, start);
  const seed = async (response = report()) => {
    fetchHost.mockResolvedValueOnce(response);
    expect((await proxy.peers(request(PEERS_PATH))).status).toBe(200);
  };
  return { release, fetchHost, report, proxy, seed };
}

it.each(["/", "/app.js"])(
  "reads a cold asset without making discovery a prerequisite: %s",
  async (path) => {
    const { proxy, fetchHost } = await setup();
    fetchHost.mockImplementation(async (input) => {
      expect(new URL(String(input)).pathname).toBe(path === "/" ? "/index.html" : path);
      return new Response(path === "/" ? "<h1>keepalive</h1>" : script);
    });
    expect((await proxy.file(request(path))).status).toBe(200);
    expect(fetchHost).toHaveBeenCalledTimes(1);
  },
);

it("retains cold discovery in the background without delaying a healthy asset", async () => {
  const { proxy, fetchHost } = await setup();
  const discovering = Promise.withResolvers<void>();
  const reply = Promise.withResolvers<Response>();
  const retained: Promise<void>[] = [];
  fetchHost.mockImplementation(async (input) => {
    if (new URL(String(input)).pathname !== PEERS_PATH) return new Response(script);
    discovering.resolve();
    return reply.promise;
  });
  try {
    const response = await proxy.file(request("/app.js"), SHARED_HOST, (work) =>
      retained.push(work),
    );
    await discovering.promise;
    expect(await response.text()).toBe(script);
    expect(retained).toHaveLength(1);
  } finally {
    reply.resolve(new Response(null, { status: 503 }));
    await Promise.all(retained);
  }
});

it("returns healthy HTML while waitUntil retains optional measurement cancellation and cleanup", async () => {
  const canceled = Promise.withResolvers<void>();
  const cleanup = Promise.withResolvers<void>();
  const measure: MeasureIngress = async ({ signal }) => {
    assertSignal(signal);
    await new Promise<void>((resolve) =>
      signal.addEventListener(
        "abort",
        () => {
          canceled.resolve();
          resolve();
        },
        { once: true },
      ),
    );
    await cleanup.promise;
    throw new Error("fixture measurement canceled");
  };
  const { proxy, fetchHost } = await setup(measure);
  fetchHost.mockImplementation(async () => new Response("<h1>keepalive</h1>"));
  const lifetime = new AbortController();
  const retained: Promise<void>[] = [];
  let joined = false;
  try {
    const response = await proxy.file(
      request("/", { signal: lifetime.signal }),
      SHARED_HOST,
      (work) => {
        const measurement = retained.length === 0;
        retained.push(
          work.finally(() => {
            if (measurement) joined = true;
          }),
        );
      },
    );
    expect(await response.text()).toBe("<h1>keepalive</h1>");
    expect(responseDiagram(response)).toContain("RTT -- ms");
    expect(joined).toBe(false);
    lifetime.abort();
    await canceled.promise;
    expect(joined).toBe(false);
  } finally {
    lifetime.abort();
    cleanup.resolve();
    await Promise.all(retained);
  }
  expect(joined).toBe(true);
});

it("uses peers learned during a cold stalled script read before the reader's remaining deadline", async () => {
  const samples: ProxyRead[] = [];
  const { proxy, fetchHost, report } = await setup(undefined, (sample) => samples.push(sample));
  vi.useFakeTimers();
  const timeout = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    const lifetime = new AbortController();
    setTimeout(() => lifetime.abort(new DOMException("deadline", "TimeoutError")), ms);
    return lifetime.signal;
  });
  const retained: Promise<void>[] = [];
  let firstSignal: AbortSignal | null | undefined;
  try {
    fetchHost.mockImplementation(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname === PEERS_PATH) {
        await new Promise<void>((resolve) => setTimeout(resolve, 100));
        return report();
      }
      if (url.origin !== SHARED_HOST) return new Response(script);
      firstSignal = init?.signal;
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), {
          once: true,
        });
      });
    });
    // the observed failed reader had already spent 266ms fetching HTML.
    const lifetime = AbortSignal.timeout(5_735);
    const began = performance.now();
    const result = proxy.file(request("/app.js", { signal: lifetime }), SHARED_HOST, (work) =>
      retained.push(work),
    );
    await vi.advanceTimersByTimeAsync(100);
    expect(
      fetchHost.mock.calls.filter(([url]) => new URL(String(url)).pathname === "/app.js"),
    ).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1_900);
    expect(
      fetchHost.mock.calls.filter(([url]) => new URL(String(url)).pathname === "/app.js"),
    ).toHaveLength(3);
    const response = await result;
    expect(response.status).toBe(200);
    expect(await response.text()).toBe(script);
    expect(lifetime.aborted).toBe(false);
    expect(performance.now() - began).toBeLessThan(5_735);
    expect(firstSignal?.aborted).toBe(true);
    expect(
      samples[0]?.attempts.find((attempt) => attempt.requestedOrigin === SHARED_HOST)?.result,
    ).toBe("canceled");
    expect(samples[0]?.attempts.some((attempt) => attempt.result === "verified")).toBe(true);
    expect(
      fetchHost.mock.calls.filter(([url]) => new URL(String(url)).pathname === "/app.js"),
    ).toHaveLength(3);
  } finally {
    await vi.advanceTimersByTimeAsync(20_000);
    await Promise.allSettled(retained);
    timeout.mockRestore();
    vi.useRealTimers();
  }
});

function assertSignal(signal: AbortSignal | undefined): asserts signal is AbortSignal {
  if (!signal) throw new Error("fixture needs a measurement signal");
}

it.each(
  [false, true].flatMap((reverse) =>
    ["stall", "body", "failure"].map((first) => ({
      reverse,
      first,
      origins: reverse ? aliases.slice(0, 2).reverse() : aliases.slice(0, 2),
    })),
  ),
)(
  "races distinct publishers within the remaining page budget: $first, reversed=$reverse",
  async ({ origins, first }) => {
    const random = vi.spyOn(Math, "random").mockReturnValue(0);
    const html = await setup();
    const { proxy, fetchHost, report, seed } = await setup();
    await seed(report(origins));
    const [awake, paused] = origins;
    vi.useFakeTimers();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
      const lifetime = new AbortController();
      setTimeout(() => lifetime.abort(new DOMException("deadline", "TimeoutError")), ms);
      return lifetime.signal;
    });
    let active = 0;
    let peak = 0;
    const requested: string[] = [];
    try {
      // HTML and script need not reach the same worker instance.
      html.fetchHost.mockImplementation(async () => {
        await new Promise<void>((resolve) => setTimeout(resolve, 2_395));
        return new Response("<h1>keepalive</h1>");
      });
      const lifetime = AbortSignal.timeout(6_000);
      const page = html.proxy.file(request("/", { signal: lifetime }));
      await vi.advanceTimersByTimeAsync(2_395);
      expect(await (await page).text()).toBe("<h1>keepalive</h1>");

      fetchHost.mockImplementation(async (input, init) => {
        const url = new URL(String(input));
        requested.push(url.origin);
        active++;
        peak = Math.max(peak, active);
        try {
          if (url.origin === awake) {
            await new Promise<void>((resolve) => setTimeout(resolve, 50));
            init?.signal?.throwIfAborted();
            return new Response(script);
          }
          // the shared address deliberately selects the paused publisher.
          expect([SHARED_HOST, paused]).toContain(url.origin);
          if (url.origin === SHARED_HOST && first === "failure")
            throw new TypeError("shared publisher unavailable");
          if (url.origin === SHARED_HOST && first === "body")
            return new Response(
              new ReadableStream({
                start(controller) {
                  controller.enqueue(new TextEncoder().encode(script.slice(0, 5)));
                },
              }),
            );
          return await new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), {
              once: true,
            });
          });
        } finally {
          active--;
        }
      });
      const result = proxy.file(request("/app.js", { signal: lifetime }));
      await vi.advanceTimersByTimeAsync(2_000);
      expect(requested[0]).toBe(SHARED_HOST);
      expect(new Set(requested.slice(1))).toEqual(new Set(origins));
      await vi.advanceTimersByTimeAsync(50);
      expect(await (await result).text()).toBe(script);
      expect(lifetime.aborted).toBe(false);
      expect(requested).toHaveLength(3);
      expect(peak).toBe(2);
      expect(active).toBe(0);
    } finally {
      await vi.advanceTimersByTimeAsync(20_000);
      timeout.mockRestore();
      vi.useRealTimers();
      random.mockRestore();
    }
  },
);

it("keeps a cold sole publisher's read budget when discovery finds no alternative", async () => {
  const { proxy, fetchHost } = await setup();
  vi.useFakeTimers();
  const timeout = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    const lifetime = new AbortController();
    setTimeout(() => lifetime.abort(new DOMException("deadline", "TimeoutError")), ms);
    return lifetime.signal;
  });
  const retained: Promise<void>[] = [];
  try {
    fetchHost.mockImplementation(async (input, init) => {
      if (new URL(String(input)).pathname === PEERS_PATH)
        return new Response(null, { status: 503 });
      await new Promise<void>((resolve) => setTimeout(resolve, 4500));
      init?.signal?.throwIfAborted();
      return new Response(script);
    });
    const result = proxy.file(request("/app.js"), SHARED_HOST, (work) => retained.push(work));
    await vi.advanceTimersByTimeAsync(2000);
    expect(
      fetchHost.mock.calls.filter(([url]) => new URL(String(url)).pathname === "/app.js"),
    ).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(2500);
    expect(await (await result).text()).toBe(script);
    expect(
      fetchHost.mock.calls.filter(([url]) => new URL(String(url)).pathname === "/app.js"),
    ).toHaveLength(1);
  } finally {
    await vi.advanceTimersByTimeAsync(20_000);
    await Promise.allSettled(retained);
    timeout.mockRestore();
    vi.useRealTimers();
  }
});

it("records bounded attempt results and correlates failures without logging remote error text", async () => {
  const samples: ProxyRead[] = [];
  const { proxy, fetchHost, report, seed } = await setup(undefined, (sample) =>
    samples.push(sample),
  );
  await seed();
  let assets = 0;
  fetchHost.mockImplementation(async (input) => {
    if (new URL(String(input)).pathname === PEERS_PATH) return report();
    if (++assets === 1) return new Response("private upstream body", { status: 503 });
    if (assets === 2) throw new Error("private transport detail");
    return new Response(script, {
      headers: {
        "Tnl-Service-Run-Id": `srun_${"a".repeat(22)}`,
        "Tnl-Visitor-Connection-Id": `vc_${"b".repeat(22)}`,
        "Tnl-Ingress-Run-Id": `ir_${"c".repeat(22)}`,
      },
    });
  });
  const requestID = crypto.randomUUID();
  const response = await proxy.file(
    request("/app.js", {
      headers: {
        "X-Keepalive-Request": requestID,
        Authorization: "Bearer private credential",
      },
    }),
  );
  expect(response.status).toBe(200);
  expect(response.headers.get("X-Keepalive-Request")).toBe(requestID);
  expect(response.headers.get("X-Keepalive-Run")).toBe(`srun_${"a".repeat(22)}`);
  expect(samples).toHaveLength(1);
  const sample = samples[0];
  expect(sample?.requestID).toBe(requestID);
  expect(
    sample?.attempts
      .filter((attempt) => attempt.path === "/app.js")
      .map((attempt) => [attempt.stage, attempt.result, attempt.status]),
  ).toEqual([
    ["body", "status", 503],
    ["headers", "transport", null],
    ["body", "verified", 200],
  ]);
  expect(sample?.attempts.at(-1)).toMatchObject({
    runID: `srun_${"a".repeat(22)}`,
    visitorConnectionID: `vc_${"b".repeat(22)}`,
    ingressRunID: `ir_${"c".repeat(22)}`,
  });
  expect(sample?.attempts.find((attempt) => attempt.result === "transport")?.causes).toEqual([
    { name: "Error" },
  ]);
  expect(JSON.stringify(samples)).not.toContain("private");
});

it("records attempt starts before a deadline without inventing a responding run", async () => {
  const starts: ProxyAttemptStart[] = [];
  const samples: ProxyRead[] = [];
  const { proxy, fetchHost, report, release, seed } = await setup(
    undefined,
    (sample) => samples.push(sample),
    (sample) => starts.push(sample),
  );
  await seed(report(aliases.slice(0, 1)));
  const pending = Promise.withResolvers<void>();
  fetchHost.mockImplementation(async (input, init) => {
    if (new URL(String(input)).origin === SHARED_HOST) throw new TypeError("private failure");
    return new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
      pending.resolve();
    });
  });
  const lifetime = new AbortController();
  const requestID = crypto.randomUUID();
  const response = proxy.file(
    request("/app.js", {
      signal: lifetime.signal,
      headers: { "X-Keepalive-Request": requestID, Authorization: "Bearer private credential" },
    }),
  );
  await pending.promise;
  expect(samples).toHaveLength(0);
  expect(starts).toMatchObject([
    {
      requestID,
      releaseID: release.id,
      attempt: 1,
      requestedOrigin: SHARED_HOST,
      requestedRunID: null,
    },
    {
      requestID,
      releaseID: release.id,
      attempt: 2,
      requestedOrigin: aliases[0],
      requestedRunID: `srun_${"0".repeat(22)}`,
    },
  ]);
  lifetime.abort(new DOMException("deadline", "TimeoutError"));
  expect((await response).status).toBe(503);
  expect(samples[0]?.attempts.at(-1)).toMatchObject({
    attempt: 2,
    requestedOrigin: aliases[0],
    requestedRunID: `srun_${"0".repeat(22)}`,
    runID: null,
    visitorConnectionID: null,
    ingressRunID: null,
    stage: "headers",
    result: "deadline",
  });
  expect(JSON.stringify({ starts, samples })).not.toContain("private");
});

it("records release, ray, colo and safe causes without copying headers or error text", async () => {
  const samples: ProxyRead[] = [];
  const { proxy, fetchHost, release } = await setup(undefined, (sample) => samples.push(sample));
  const cause = Object.assign(new Error("private socket detail"), { code: "ECONNRESET" });
  const error = new TypeError("private fetch detail", { cause });
  fetchHost.mockRejectedValue(error);
  const incoming = Object.assign(
    request("/app.js", {
      headers: {
        "CF-Ray": "a60235872cf36cfe-IAD",
        Authorization: "Bearer private credential",
        Cookie: "private visitor identity",
      },
    }),
    { cf: { colo: "LAX", httpProtocol: "HTTP/2", clientTcpRtt: 12.25 } },
  );
  const before = Date.now();
  expect((await proxy.file(incoming)).status).toBe(503);
  expect(samples).toHaveLength(1);
  expect(samples[0]).toMatchObject({
    releaseID: release.id,
    rayID: "a60235872cf36cfe-IAD",
    edgeColo: "LAX",
    clientRTTMs: 12.25,
    requestAborted: false,
    status: 503,
  });
  expect(samples[0]?.startedAtUnixMS).toBeGreaterThanOrEqual(before);
  expect(samples[0]?.startedAtUnixMS).toBeLessThanOrEqual(Date.now());
  expect(samples[0]?.attempts[0]?.causes).toEqual([
    { name: "TypeError" },
    { name: "Error", code: "ECONNRESET" },
  ]);
  expect(error.cause).toBe(cause);
  expect(cause.message).toBe("private socket detail");
  expect(JSON.stringify(samples)).not.toContain("private");
});

it.each(["headers", "body"])(
  "records the failing phase when a read hits its deadline: %s",
  async (stage) => {
    const samples: ProxyRead[] = [];
    const { proxy, fetchHost } = await setup(undefined, (sample) => samples.push(sample));
    const hit = Promise.withResolvers<void>();
    fetchHost.mockImplementation(async (_input, init) => {
      if (stage === "body")
        return new Response(
          new ReadableStream({
            start() {
              hit.resolve();
            },
          }),
        );
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("private error detail")), {
          once: true,
        });
        hit.resolve();
      });
    });
    const lifetime = new AbortController();
    const response = proxy.file(
      request("/app.js", {
        signal: lifetime.signal,
        headers: {
          "X-Keepalive-Request": "private untrusted identifier",
        },
      }),
    );
    await hit.promise;
    lifetime.abort(new DOMException("deadline", "TimeoutError"));
    expect((await response).status).toBe(503);
    expect(samples[0]?.attempts).toHaveLength(1);
    expect(samples[0]?.attempts[0]).toMatchObject({
      stage,
      result: "deadline",
      status: stage === "body" ? 200 : null,
    });
    expect(samples[0]).toMatchObject({
      requestAborted: true,
      rayID: null,
      edgeColo: null,
      clientRTTMs: null,
    });
    expect(JSON.stringify(samples)).not.toContain("private");
  },
);

it("proxies a fresh, bounded run-bound path check without forwarding private headers", async () => {
  const { proxy, release, fetchHost, report } = await setup();
  const challenge = "00000000-0000-4000-8000-000000000001";
  fetchHost.mockResolvedValueOnce(report(aliases.slice(0, 1)));
  fetchHost.mockResolvedValueOnce(
    Response.json(observePath(new Headers(), release.id, `srun_${"0".repeat(22)}`, challenge)),
  );
  const response = await proxy.path(
    Object.assign(
      request(`${PATH_CHECK}?challenge=${challenge}`, {
        headers: { Cookie: "secret" },
      }),
      {
        cf: { colo: "SJC" },
      },
    ),
  );
  expect(response.status).toBe(200);
  const body = await response.json();
  expect(body).toMatchObject({
    edge: "SJC",
    attempts: 1,
    path: { challenge, ingressRegion: null, releaseID: release.id },
  });
  expect(response.headers.get("Cache-Control")).toContain("no-store");
  for (const [, init] of fetchHost.mock.calls)
    expect(new Headers(init?.headers).has("Cookie")).toBe(false);
});

it("rejects replayed or wrong-run path observations and invalid queries", async () => {
  const { proxy, release, fetchHost, report } = await setup();
  const challenge = "00000000-0000-4000-8000-000000000001";
  expect((await proxy.path(request(PATH_CHECK))).status).toBe(400);
  expect((await proxy.path(request(`${PATH_CHECK}?challenge=${challenge}&extra=1`))).status).toBe(
    400,
  );
  expect(fetchHost).not.toHaveBeenCalled();
  fetchHost.mockImplementation(async (url) =>
    new URL(String(url)).pathname === PEERS_PATH
      ? report(aliases.slice(0, 1))
      : Response.json(observePath(new Headers(), release.id, `srun_${"x".repeat(22)}`, challenge)),
  );
  expect((await proxy.path(request(`${PATH_CHECK}?challenge=${challenge}`))).status).toBe(503);
});

it("carries the selected HTML response's path in navigation timing without changing pinned bytes", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  await seed(report(aliases.slice(0, 1), 0, ["quiet-pine"]));
  fetchHost.mockResolvedValueOnce(
    new Response("<h1>keepalive</h1>", {
      headers: {
        ...pathHeaders(`srun_${"0".repeat(22)}`),
        "Server-Timing": 'forged;desc="unsafe"',
      },
    }),
  );
  const response = await proxy.file(
    Object.assign(request("/"), {
      cf: { colo: "SJC", httpProtocol: "HTTP/2", clientTcpRtt: 8.25 },
    }),
  );
  expect(await response.text()).toBe("<h1>keepalive</h1>");
  const timing = response.headers.get("Server-Timing") ?? "";
  const diagram = navigationPath([{ name: "keepalive", description: timing.split('"')[1] ?? "" }]);
  expect(diagram).toContain("edge (cloudflare:sjc)");
  expect(diagram).toContain("you\n | https · RTT 8.3 ms\n v\nedge");
  expect(diagram).toContain(" | https · RTT -- ms\n v\ningress");
  expect(diagram).toContain("relay (aws:us-west-1)");
  expect(diagram).toContain("hosting browser (quiet-pine)");
  expect(diagram).toContain("wss");
  expect(timing).not.toContain("forged");
  expect(response.headers.has("Tnl-Service-Run-Id")).toBe(false);
  expect(fetchHost.mock.calls).toHaveLength(2);
});

it.each(["match", "cached", "other ingress", "restarted", "missing", "stale", "failed"])(
  "uses the Worker's own matching, fresh ingress sample: %s",
  async (kind) => {
    const run = `ir_${"a".repeat(22)}`;
    const measuredAt = new Date(
      Date.now() - (kind === "stale" ? 20_000 : kind === "cached" ? 10_000 : 0),
    ).toISOString();
    const measure = vi.fn<MeasureIngress>(async () => {
      if (kind === "failed") throw new Error("unavailable");
      return {
        url: "https://ingress.example.test",
        region: "aws:us-east-1",
        rttMs: 21.25,
        ingressId: "ingress-east",
        ingressRunId: run,
        measuredAt,
      };
    });
    const { proxy, fetchHost, report, seed } = await setup(measure);
    await seed(report(aliases.slice(0, 1)));
    const asset = new Response("<h1>keepalive</h1>", {
      headers: {
        "Tnl-Service-Run-Id": `srun_${"0".repeat(22)}`,
        "Tnl-Visitor-Connection-Id": "vc-fixture",
        "Tnl-Access-Path": "public",
        ...(kind === "missing"
          ? {}
          : {
              "Tnl-Ingress-Id": kind === "other ingress" ? "ingress-west" : "ingress-east",
              "Tnl-Ingress-Run-Id": kind === "restarted" ? `ir_${"b".repeat(22)}` : run,
            }),
      },
    });
    fetchHost.mockImplementation(async (input) =>
      new URL(String(input)).pathname === PEERS_PATH ? report(aliases.slice(0, 1)) : asset.clone(),
    );
    const tasks: Promise<void>[] = [];
    const response = await proxy.file(request("/"), SHARED_HOST, (work) => tasks.push(work));
    await Promise.all(tasks);
    expect(await response.text()).toBe("<h1>keepalive</h1>");
    const diagram = responseDiagram(response);
    expect(diagram).toContain(
      ` | https · RTT ${kind === "match" || kind === "cached" ? "21.3" : "--"} ms\n v\ningress`,
    );
    expect(measure).toHaveBeenCalledWith({ signal: expect.any(AbortSignal) });
    expect(fetchHost).toHaveBeenCalledTimes(3); // seed, background refresh, asset
    expect(response.headers.get("Cache-Control")).toBe("no-store, no-transform");
    if (kind === "cached") {
      const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(measuredAt) + 14_000);
      try {
        const next = await proxy.file(request("/"), SHARED_HOST, (work) => tasks.push(work));
        await Promise.all(tasks);
        expect(await next.text()).toBe("<h1>keepalive</h1>");
        expect(measure).toHaveBeenCalledTimes(1);
        expect(responseDiagram(next)).toContain("https · RTT 21.3 ms");
        clock.mockReturnValue(Date.parse(measuredAt) + 15_000);
        expect(responseDiagram(next)).not.toContain("RTT 21.3 ms");
      } finally {
        clock.mockRestore();
      }
    }
  },
);

it("keeps each reader's connection RTT out of shared publisher state", async () => {
  const { proxy, fetchHost, report } = await setup();
  fetchHost.mockImplementation(async (input) =>
    new URL(String(input)).pathname === PEERS_PATH
      ? report(aliases.slice(0, 1))
      : new Response("<h1>keepalive</h1>", {
          headers: {
            "Tnl-Service-Run-Id": `srun_${"0".repeat(22)}`,
            "Tnl-Visitor-Connection-Id": "vc-fixture",
            "Server-Timing": 'keepalive;desc="forged"',
            "CF-Client-TCP-RTT": "999",
          },
        }),
  );
  for (const cf of [
    { httpProtocol: "HTTP/2", clientTcpRtt: 8.25 },
    { httpProtocol: "HTTP/3", clientQuicRtt: 20.25, clientTcpRtt: 999 },
    undefined,
  ]) {
    const response = await proxy.file(Object.assign(request("/"), { cf }));
    const diagram = responseDiagram(response);
    const timing = cf === undefined ? "--" : cf.httpProtocol === "HTTP/3" ? "20.3" : "8.3";
    expect(diagram).toContain(`you\n | https · RTT ${timing} ms\n v\nedge`);
    expect(diagram).toContain(" | https · RTT -- ms\n v\ningress");
    expect(diagram).not.toContain("999");
    expect(diagram).not.toContain("forged");
    expect(await response.text()).toBe("<h1>keepalive</h1>");
    expect(response.headers.get("Cache-Control")).toBe("no-store, no-transform");
  }
  // cold reads do not need a discovery request or a per-reader RTT probe.
  expect(fetchHost).toHaveBeenCalledTimes(3);
});

it.each(["missing", "malformed"])("does not publish %s HTML path metadata", async (kind) => {
  const { proxy, fetchHost, report, seed } = await setup();
  await seed(report(aliases.slice(0, 1), 0, ["quiet-pine"]));
  fetchHost.mockResolvedValueOnce(
    new Response("<h1>keepalive</h1>", {
      headers:
        kind === "missing"
          ? {}
          : {
              "Tnl-Service-Run-Id": `srun_${"0".repeat(22)}`,
              "Tnl-Visitor-Connection-Id": "vc-fixture",
              "Tnl-Access-Path": "public",
              "Tnl-Ingress-Region": kind === "malformed" ? "invalid" : "aws:us-east-1",
            },
    }),
  );
  const response = await proxy.file(request("/"));
  expect(response.status).toBe(200);
  expect(responseDiagram(response)).toContain("ingress (unknown)");
  if (kind !== "malformed")
    expect(responseDiagram(response)).toContain("hosting browser (unknown)");
});

it("attributes a shared read to its responding run rather than the discovery run", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  await seed(report(aliases, 0, ["quiet-pine", "silver-stone"]));
  fetchHost.mockImplementation(
    async () =>
      new Response("<h1>keepalive</h1>", {
        headers: {
          "Tnl-Service-Run-Id": `srun_${"1".repeat(22)}`,
          "Tnl-Visitor-Connection-Id": "vc-fixture",
          "Tnl-Access-Path": "public",
          "Tnl-Ingress-Region": "aws:us-west-1",
        },
      }),
  );
  const response = await proxy.file(request("/"));
  expect(await response.text()).toBe("<h1>keepalive</h1>");
  expect(String(fetchHost.mock.calls.at(-1)?.[0])).toBe(`${SHARED_HOST}/index.html`);
  const diagram = responseDiagram(response);
  expect(diagram).toContain("hosting browser (silver-stone)");
  expect(diagram).toContain("ingress (aws:us-west-1)");
  expect(diagram).not.toContain("quiet-pine");
});

it("does not attribute an exact fallback's path to a different run", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  await seed(report(aliases.slice(0, 1), 0, ["quiet-pine"]));
  fetchHost.mockResolvedValueOnce(new Response(null, { status: 503 }));
  fetchHost.mockResolvedValueOnce(
    new Response("<h1>keepalive</h1>", {
      headers: {
        "Tnl-Service-Run-Id": `srun_${"1".repeat(22)}`,
        "Tnl-Visitor-Connection-Id": "vc-fixture",
        "Tnl-Access-Path": "public",
        "Tnl-Ingress-Region": "aws:us-east-1",
      },
    }),
  );
  const response = await proxy.file(request("/"));
  expect(response.status).toBe(200);
  const diagram = responseDiagram(response);
  expect(diagram).toContain("ingress (unknown)");
  expect(diagram).toContain("hosting browser (unknown)");
});

it("shows the name of the browser that served the HTML after another browser fails", async () => {
  const random = vi.spyOn(Math, "random").mockReturnValue(0);
  try {
    const { proxy, fetchHost, report, seed } = await setup();
    await seed(report(aliases.slice(0, 2), 0, ["quiet-pine", "silver-stone"]));
    fetchHost.mockResolvedValueOnce(new Response(null, { status: 503 }));
    fetchHost.mockResolvedValueOnce(
      new Response("<h1>keepalive</h1>", {
        headers: {
          "Tnl-Service-Run-Id": `srun_${"1".repeat(22)}`,
          "Tnl-Visitor-Connection-Id": "vc-fixture",
        },
      }),
    );
    const response = await proxy.file(request("/"));
    expect(response.status).toBe(200);
    const diagram = responseDiagram(response);
    expect(diagram).toContain("hosting browser (silver-stone)");
    expect(diagram).not.toContain("quiet-pine");
    expect(response.headers.get("X-Keepalive-Run")).toBe(`srun_${"1".repeat(22)}`);
    expect(fetchHost.mock.calls.map(([url]) => String(url))).toContain(
      String(new URL("/index.html", aliases[1])),
    );
  } finally {
    random.mockRestore();
  }
});

it("does not contact a host for the old font URL", async () => {
  const { proxy, fetchHost } = await setup();
  expect((await proxy.file(request(legacyFontPath))).status).toBe(404);
  expect(fetchHost).not.toHaveBeenCalled();
});

it("checks the script before serving it and does not pass through credentials", async () => {
  const { proxy, fetchHost, seed } = await setup();
  await seed();
  fetchHost.mockResolvedValueOnce(new Response("export const version = 2;"));
  fetchHost.mockResolvedValueOnce(
    new Response(script, {
      status: 302,
      headers: { Location: "https://other.example/app.js" },
    }),
  );
  fetchHost.mockResolvedValueOnce(new Response(script, { headers: { "Set-Cookie": "unsafe=1" } }));

  const response = await proxy.file(request("/app.js", { headers: { Cookie: "private=1" } }));
  expect(await response.text()).toBe(script);
  expect(response.headers.get("Set-Cookie")).toBeNull();
  expect(response.headers.get("Cache-Control")).toBe("no-store, no-transform");
  const calls = fetchHost.mock.calls.map(([url]) => String(url));
  const files = calls.filter((url) => new URL(url).pathname === "/app.js");
  expect(calls.filter((url) => new URL(url).pathname === PEERS_PATH)).toEqual([
    `${SHARED_HOST}${PEERS_PATH}`,
  ]);
  expect(files[0]).toBe(`${SHARED_HOST}/app.js`);
  expect(new Set(files).size).toBe(3);
  expect(files.slice(1).every((url) => aliases.some((origin) => url === `${origin}/app.js`))).toBe(
    true,
  );
  for (const [, init] of fetchHost.mock.calls) {
    expect(init?.credentials).toBe("omit");
    expect(init?.redirect).toBe("manual");
    expect(new Headers(init?.headers).has("Cookie")).toBe(false);
  }
});

it("lets a peer check seed candidates and refreshes via a known alias", async () => {
  const { proxy, fetchHost, report } = await setup();
  fetchHost.mockResolvedValueOnce(report(aliases.slice(0, 1)));
  expect((await proxy.peers(request(PEERS_PATH))).status).toBe(200);
  fetchHost.mockResolvedValueOnce(report()).mockResolvedValueOnce(new Response(script));
  const tasks: Promise<void>[] = [];
  expect(
    (await proxy.file(request("/app.js"), SHARED_HOST, (work) => tasks.push(work))).status,
  ).toBe(200);
  await Promise.all(tasks);
  expect(fetchHost.mock.calls.map(([url]) => String(url))).toEqual([
    `${SHARED_HOST}${PEERS_PATH}`,
    `${aliases[0]}${PEERS_PATH}`,
    `${SHARED_HOST}/app.js`,
  ]);
  fetchHost.mockImplementation(async () => new Response(script));
  const responses = await Promise.all([
    proxy.file(request("/app.js")),
    proxy.file(request("/app.js")),
    proxy.file(request("/app.js")),
  ]);
  expect(responses.every((response) => response.status === 200)).toBe(true);
  expect(
    new Set(fetchHost.mock.calls.slice(3).map(([url]) => new URL(String(url)).origin)),
  ).toEqual(new Set([SHARED_HOST]));
});

it("tries the shared asset before discovery when hosts stop", async () => {
  const { proxy, fetchHost } = await setup();
  fetchHost.mockRejectedValue(new Error("No connection"));
  const response = await proxy.file(request("/"));
  expect(response.status).toBe(503);
  expect(response.body).toBeNull();
  expect(response.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
  expect(response.headers.get("Cache-Control")).toBe("no-store, no-transform");
  expect(response.headers.get("Location")).toBeNull();
  expect(response.headers.get(NO_HOST_HEADER)).toBeNull();
  expect((await proxy.file(request(WORKER_PATH))).status).toBe(404);
  expect(fetchHost.mock.calls.map(([url]) => String(url))).toEqual([
    `${SHARED_HOST}/index.html`,
    `${SHARED_HOST}${PEERS_PATH}`,
  ]);
});

it("marks only completed peer searches and invalidates an older audience sample", async () => {
  const { proxy, fetchHost, report } = await setup();
  const message = {
    ...(await report(aliases.slice(0, 1)).json()),
    audience: { hosts: 1, tabs: 20_000, sampling: true, saturated: false },
  };
  fetchHost.mockResolvedValueOnce(Response.json(message));
  expect((await proxy.peers(request(PEERS_PATH))).status).toBe(200);
  const refresh = Promise.withResolvers<Response>();
  fetchHost.mockReturnValueOnce(refresh.promise);
  const tasks: Promise<void>[] = [];
  const audience = () =>
    proxy.audience(request("/__keepalive/audience"), (work) => tasks.push(work));
  expect(audience().status).toBe(200);
  fetchHost.mockImplementation(async () => new Response(null, { status: 503 }));
  const canceled = await proxy.peers(request(PEERS_PATH, { signal: AbortSignal.abort() }));
  expect(canceled.headers.get(NO_HOST_HEADER)).toBeNull();
  const offline = await proxy.peers(request(PEERS_PATH));
  expect(offline.status).toBe(503);
  expect(offline.headers.get(NO_HOST_HEADER)).toBe("1");
  refresh.resolve(Response.json(message));
  await Promise.all(tasks);
  expect(audience().status).toBe(204);
  // a new search may learn about a replacement through the shared address.
  fetchHost.mockResolvedValueOnce(Response.json(message));
  expect((await proxy.peers(request(PEERS_PATH))).status).toBe(200);
  expect(audience().status).toBe(200);
});

it("serves one recent audience observation to many tabs and expires it if refresh stalls", async () => {
  const { proxy, fetchHost, report } = await setup();
  vi.useFakeTimers();
  try {
    const msg = await report().json();
    fetchHost.mockResolvedValueOnce(
      Response.json({
        ...msg,
        audience: { hosts: 400, tabs: 20000, sampling: true, saturated: false },
      }),
    );
    await proxy.peers(request(PEERS_PATH));
    const refresh = Promise.withResolvers<Response>();
    fetchHost.mockReturnValueOnce(refresh.promise);
    const tasks: Promise<void>[] = [];
    const read = () => proxy.audience(request("/__keepalive/audience"), (work) => tasks.push(work));
    for (let i = 0; i < 10; i++)
      expect(await read().json()).toMatchObject({
        releaseID: msg.releaseID,
        tabs: 20000,
        sampling: true,
      });
    expect(fetchHost).toHaveBeenCalledTimes(2); // discovery and one refresh
    vi.setSystemTime(Date.now() + 61_000);
    expect(read().status).toBe(204);
    refresh.resolve(new Response(null, { status: 503 }));
    await Promise.all(tasks);
  } finally {
    vi.useRealTimers();
  }
});

it("rediscovers a live publisher before spending the last asset attempt on stale aliases", async () => {
  const { proxy, fetchHost, report } = await setup();
  fetchHost.mockResolvedValueOnce(report(aliases.slice(0, 1)));
  expect((await proxy.peers(request(PEERS_PATH))).status).toBe(200);
  fetchHost.mockClear();
  const live = `https://p-${"d".repeat(26)}.${HOST_PARENT}`;
  fetchHost.mockImplementation(async (input) => {
    const url = new URL(String(input));
    if (url.href === SHARED_HOST + PEERS_PATH) return report([live]);
    if (url.origin === live && url.pathname === "/app.js") return new Response(script);
    throw new Error("publisher retired");
  });
  expect(await (await proxy.file(request("/app.js"))).text()).toBe(script);
  const calls = fetchHost.mock.calls.map(([url]) => String(url));
  expect(calls.slice(2)).toEqual([SHARED_HOST + PEERS_PATH, live + "/app.js"]);
  expect(new Set(calls.slice(0, 2)).size).toBe(2);
});

it("does not give an old forwarded alias a fresh lifetime", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  await seed(report(aliases, 61_000));
  fetchHost.mockImplementation(async () => new Response(script));
  expect((await proxy.file(request("/app.js"))).status).toBe(200);
  expect(fetchHost.mock.calls.map(([url]) => String(url))).toEqual([
    `${SHARED_HOST}${PEERS_PATH}`,
    `${SHARED_HOST}/app.js`,
  ]);
});

it("gives a publisher more than one second for headers even when there are alternatives", async () => {
  const { proxy, fetchHost, seed } = await setup();
  vi.useFakeTimers();
  try {
    await seed();
    fetchHost.mockImplementationOnce(async (_input, init) => {
      await new Promise((resolve) => setTimeout(resolve, 1500));
      init?.signal?.throwIfAborted();
      return new Response(script);
    });
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(1500);
    expect(await (await result).text()).toBe(script);
    expect(fetchHost).toHaveBeenCalledTimes(2);
  } finally {
    vi.useRealTimers();
  }
});

it("switches away from a host silent before headers and lets the next body finish", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  vi.useFakeTimers();
  try {
    await seed(report(aliases.slice(0, 1)));
    let headerSignal: AbortSignal | null | undefined;
    fetchHost.mockImplementationOnce((_input, init) => {
      headerSignal = init?.signal;
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("no headers")), {
          once: true,
        });
      });
    });
    let bodySignal: AbortSignal | null | undefined;
    fetchHost.mockImplementationOnce(async (_input, init) => {
      bodySignal = init?.signal;
      return new Response(
        new ReadableStream({
          start(controller) {
            setTimeout(() => {
              controller.enqueue(new TextEncoder().encode(script));
              controller.close();
            }, 1500);
          },
        }),
      );
    });
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(1999);
    expect(fetchHost).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetchHost).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1500);
    expect(await (await result).text()).toBe(script);
    expect(headerSignal?.aborted).toBe(true);
    expect(bodySignal?.aborted).toBe(false);
    const [first, second] = fetchHost.mock.calls.slice(1).map(([url]) => new URL(String(url)));
    expect(first?.origin).not.toBe(second?.origin);
  } finally {
    vi.useRealTimers();
  }
});

it("returns an empty 503 without copying request or upstream error data", async () => {
  const { proxy, fetchHost } = await setup();
  fetchHost.mockResolvedValueOnce(
    new Response("cloudflare private body", {
      status: 503,
      headers: {
        "CF-Ray": "a60235872cf36cfe-IAD",
        "CF-Error-Type": "522",
        "CF-Error-Origin": "edge",
        Server: "cloudflare",
        "Tnl-Error-Code": "not a diagnostic code",
      },
    }),
  );
  const response = await proxy.file(
    request("/", { headers: { "CF-Ray": "untrusted value", Authorization: "Bearer secret" } }),
  );
  expect(response.status).toBe(503);
  expect(await response.text()).toBe("");
  expect(response.headers.has("CF-Error-Type")).toBe(false);
  expect(response.headers.has("CF-Ray")).toBe(false);
  for (const [, init] of fetchHost.mock.calls)
    expect(new Headers(init?.headers).has("Authorization")).toBe(false);
});

it("recovers from a body transport failure with a complete alternate copy", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  await seed(report(aliases.slice(0, 1)));
  fetchHost.mockResolvedValueOnce(
    new Response(
      new ReadableStream({
        pull(stream) {
          stream.error(new TypeError("body transport closed"));
        },
      }),
    ),
  );
  fetchHost.mockResolvedValueOnce(new Response(script));
  expect(await (await proxy.file(request("/app.js"))).text()).toBe(script);
  expect(fetchHost).toHaveBeenCalledTimes(3);
  const [first, second] = fetchHost.mock.calls.slice(1).map(([url]) => new URL(String(url)));
  expect(first?.origin).not.toBe(second?.origin);
});

it("uses an awake host when another stops partway through a file", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  vi.useFakeTimers();
  try {
    await seed(report(aliases.slice(0, 2)));
    const canceled = vi.fn();
    fetchHost.mockResolvedValueOnce(
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(script.slice(0, 5)));
          },
          cancel: canceled,
        }),
        { headers: { "Tnl-Service-Run-Id": `srun_${"0".repeat(22)}` } },
      ),
    );
    fetchHost.mockResolvedValueOnce(new Response(script));
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(fetchHost).toHaveBeenCalledTimes(3);
    expect(await (await result).text()).toBe(script);
    expect(canceled).toHaveBeenCalledOnce();
    expect(fetchHost.mock.calls.slice(1).map(([url]) => new URL(String(url)).origin)).toEqual([
      SHARED_HOST,
      aliases[1],
    ]);
  } finally {
    vi.useRealTimers();
  }
});

it("keeps a slow complete copy if the alternate host fails", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  vi.useFakeTimers();
  try {
    await seed(report(aliases.slice(0, 2)));
    let original: AbortSignal | null | undefined;
    fetchHost.mockImplementationOnce(async (_input, init) => {
      original = init?.signal;
      return new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(script.slice(0, 5)));
            setTimeout(() => {
              controller.enqueue(new TextEncoder().encode(script.slice(5)));
              controller.close();
            }, 3_000);
          },
        }),
        { headers: { "Tnl-Service-Run-Id": `srun_${"0".repeat(22)}` } },
      );
    });
    fetchHost.mockRejectedValueOnce(new Error("alternate suspended"));
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(fetchHost).toHaveBeenCalledTimes(3);
    expect(original?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await (await result).text()).toBe(script);
  } finally {
    vi.useRealTimers();
  }
});

it("joins a suspended host's canceled body before returning the alternate copy", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  vi.useFakeTimers();
  const cleanup = Promise.withResolvers<void>();
  const canceling = Promise.withResolvers<void>();
  try {
    await seed(report(aliases.slice(0, 2)));
    const canceled = vi.fn(() => {
      canceling.resolve();
      return cleanup.promise;
    });
    fetchHost.mockResolvedValueOnce(new Response(new ReadableStream({ cancel: canceled })));
    fetchHost.mockResolvedValueOnce(new Response(script));
    let finished = false;
    const result = proxy.file(request("/app.js")).then((response) => {
      finished = true;
      return response;
    });
    await vi.advanceTimersByTimeAsync(2_000);
    await canceling.promise;
    expect(canceled).toHaveBeenCalledOnce();
    expect(finished).toBe(false);
    expect(fetchHost).toHaveBeenCalledTimes(2);
    cleanup.resolve();
    expect(await (await result).text()).toBe(script);
  } finally {
    cleanup.resolve();
    vi.useRealTimers();
  }
});

it("cancels both reads when the visitor leaves without starting another host", async () => {
  const { proxy, fetchHost, seed } = await setup();
  vi.useFakeTimers();
  try {
    await seed();
    const canceled = vi.fn();
    fetchHost.mockImplementation(
      async (input) =>
        new Response(new ReadableStream({ cancel: canceled }), {
          headers: {
            "Tnl-Service-Run-Id":
              new URL(String(input)).origin === SHARED_HOST
                ? `srun_${"0".repeat(22)}`
                : `srun_${"1".repeat(22)}`,
          },
        }),
    );
    const lifetime = new AbortController();
    const result = proxy.file(request("/app.js", { signal: lifetime.signal }));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(fetchHost).toHaveBeenCalledTimes(3);
    lifetime.abort();
    expect((await result).status).toBe(503);
    expect(canceled).toHaveBeenCalledTimes(2);
    expect(fetchHost).toHaveBeenCalledTimes(3);
  } finally {
    vi.useRealTimers();
  }
});

it("briefly avoids a suspended host and lets it serve again after resuming", async () => {
  const { proxy, fetchHost, report } = await setup();
  vi.useFakeTimers();
  const random = vi.spyOn(Math, "random").mockReturnValue(0);
  try {
    let suspended: string | undefined;
    let resumed = false;
    fetchHost.mockImplementation(async (input) => {
      const url = new URL(String(input));
      if (url.pathname === PEERS_PATH) return report();
      if (url.origin === SHARED_HOST) return new Response(null, { status: 503 });
      if (suspended === undefined) {
        suspended = url.href;
        return new Response(new ReadableStream());
      }
      return new Response(script);
    });
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(await (await result).text()).toBe(script);
    expect(suspended).toBeDefined();
    fetchHost.mockClear();
    expect(await (await proxy.file(request("/app.js"))).text()).toBe(script);
    expect(fetchHost.mock.calls.map(([url]) => String(url))).not.toContain(suspended);
    await vi.advanceTimersByTimeAsync(5_000);
    fetchHost.mockClear();
    for (let i = 0; i < aliases.length; i++)
      expect(await (await proxy.file(request("/app.js"))).text()).toBe(script);
    resumed = fetchHost.mock.calls.some(([url]) => String(url) === suspended);
    expect(resumed).toBe(true);
  } finally {
    random.mockRestore();
    vi.useRealTimers();
  }
});

it("keeps at most two file reads active and the original attempt and search limits", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  vi.useFakeTimers();
  const timeout = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    const lifetime = new AbortController();
    setTimeout(() => lifetime.abort(new DOMException("deadline", "TimeoutError")), ms);
    return lifetime.signal;
  });
  let active = 0;
  let peak = 0;
  try {
    await seed();
    fetchHost.mockImplementation(async (input) => {
      if (new URL(String(input)).pathname === PEERS_PATH) return report();
      active++;
      peak = Math.max(peak, active);
      return new Response(
        new ReadableStream({
          cancel: () => {
            active--;
          },
        }),
      );
    });
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(20_000);
    expect((await result).status).toBe(503);
    expect(peak).toBe(2);
    expect(active).toBe(0);
    expect(
      fetchHost.mock.calls.filter(([url]) => new URL(String(url)).pathname === "/app.js"),
    ).toHaveLength(3);
  } finally {
    timeout.mockRestore();
    vi.useRealTimers();
  }
});

it("keeps a known sole publisher's slow read when its alias fails", async () => {
  const { proxy, fetchHost, report, seed } = await setup();
  vi.useFakeTimers();
  try {
    await seed(report(aliases.slice(0, 1)));
    let original: AbortSignal | null | undefined;
    fetchHost.mockImplementation(async (input, init) => {
      if (new URL(String(input)).origin !== SHARED_HOST)
        throw new TypeError("exact alias unavailable");
      original = init?.signal;
      await new Promise((resolve) => setTimeout(resolve, 4_500));
      init?.signal?.throwIfAborted();
      return new Response(script);
    });
    const result = proxy.file(request("/app.js"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(original?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2_500);
    expect(await (await result).text()).toBe(script);
    expect(fetchHost).toHaveBeenCalledTimes(3);
  } finally {
    vi.useRealTimers();
  }
});
