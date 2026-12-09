import { expect, it, vi } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { observeInfrastructure } from "./infra-samples.ts";
import { copyTransfers, distribution, periodic, probeHost } from "./measure.ts";
import { HOST_PARENT } from "../src/peers/host.ts";
import { digest } from "../src/release.ts";

const host = {
  origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
  publisherID: `pub_${"b".repeat(22)}`,
  runID: `srun_${"c".repeat(22)}`,
  runNumber: "2",
};
const bytes = new TextEncoder().encode("pinned");
const asset = { path: "/index.html", size: bytes.length, sha256: await digest(bytes) };

it("counts only complete, pinned bytes from the exact live run", async () => {
  for (const [run, body, status, ok] of [
    [host.runID, "pinned", 200, true],
    ["old", "pinned", 200, false],
    [host.runID, "edited", 200, false],
    [host.runID, "pinned!", 200, false],
    [host.runID, "pinned", 503, false],
  ] as const) {
    const get = vi.fn(
      async () => new Response(body, { status, headers: { "X-Keepalive-Run": run } }),
    );
    expect((await probeHost(host, asset, new AbortController().signal, get)).ok).toBe(ok);
    expect(get).toHaveBeenCalledWith(
      new URL(asset.path, host.origin),
      expect.objectContaining({ redirect: "manual", credentials: "omit" }),
    );
  }
});

it("retains exact-run failure stages, status, and safe cause codes without retrying", async () => {
  const reset = Object.assign(new Error("secret endpoint"), { code: "ECONNRESET" });
  const transport = new TypeError("secret URL", { cause: reset });
  for (const [get, reason, stage, status] of [
    [async () => new Response("no", { status: 503 }), "status", "response", 503],
    [
      async () => new Response("pinned", { headers: { "X-Keepalive-Run": "secret" } }),
      "wrong_run",
      "run",
      200,
    ],
    [
      async () => new Response("short", { headers: { "X-Keepalive-Run": host.runID } }),
      "integrity",
      "body",
      200,
    ],
    [
      async () => new Response("pinned!", { headers: { "X-Keepalive-Run": host.runID } }),
      "integrity",
      "body",
      200,
    ],
    [
      async () => new Response("edited", { headers: { "X-Keepalive-Run": host.runID } }),
      "integrity",
      "integrity",
      200,
    ],
    [
      async () => {
        throw transport;
      },
      "transport",
      "response",
      null,
    ],
    [
      async () =>
        new Response(
          new ReadableStream({
            start(c) {
              c.error(transport);
            },
          }),
          {
            headers: { "X-Keepalive-Run": host.runID },
          },
        ),
      "transport",
      "body",
      200,
    ],
  ] as const) {
    const fetcher = vi.fn(get);
    const result = await probeHost(host, asset, new AbortController().signal, fetcher);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.failure.code).toBe("keepalive.host_probe_failed");
      expect(result.failure.retryable).toBe(reason === "status" || reason === "transport");
    }
    expect(result.observation).toMatchObject({
      ok: false,
      reason,
      stage,
      status,
      expectedRunID: host.runID,
      expectedRunNumber: host.runNumber,
    });
    expect(JSON.stringify(result.observation)).not.toContain("secret");
    expect(fetcher).toHaveBeenCalledOnce();
    if (!result.ok && reason === "transport") {
      expect(result.observation.causes).toContainEqual({ name: "Error", code: "ECONNRESET" });
      expect(result.failure.cause).toBeDefined();
    }
  }
});

it("distinguishes caller cancellation from the fixed six-second probe deadline", async () => {
  for (const abort of ["caller_stop", "caller_deadline", "probe_deadline"]) {
    const caller = new AbortController();
    const deadline = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(deadline.signal);
    const get = vi.fn(async (_input: unknown, init?: RequestInit) => {
      if (abort === "caller_stop") caller.abort();
      else
        (abort === "caller_deadline" ? caller : deadline).abort(
          new DOMException("deadline", "TimeoutError"),
        );
      init?.signal?.throwIfAborted();
      return new Response();
    });
    try {
      const result = await probeHost(host, asset, caller.signal, get);
      expect(timeout).toHaveBeenCalledWith(6_000);
      expect(result.observation.reason).toBe(abort === "caller_stop" ? "canceled" : "deadline");
      expect(result.observation.abortSource).toBe(abort === "probe_deadline" ? "probe" : "caller");
      if (!result.ok) {
        expect(result.failure.retryable).toBe(abort !== "caller_stop");
        expect(result.failure.cause).toBe(
          abort === "probe_deadline" ? deadline.signal.reason : caller.signal.reason,
        );
      }
    } finally {
      timeout.mockRestore();
    }
  }
});

it("does not count an unrelated visit or turn incomplete transfers into a successful copy", () => {
  const transfers = copyTransfers({ id: "test", assets: [asset] }, "https://start.test");
  transfers.request("page", "https://start.test/index.html", "GET");
  transfers.finish("page", 999);
  transfers.request("partial", `${host.origin}${asset.path}`, "GET");
  transfers.fail("partial");
  transfers.request("copied", "https://start.test/__keepalive/artifact/index.html", "GET");
  transfers.response("copied", 200);
  transfers.finish("copied", 45);
  expect(transfers.snapshot()).toEqual({
    encodedHttpBytesObserved: 45,
    completeTransfers: 1,
    completeWireSample: false,
    interruptedTransfers: 1,
    decodedManifestBytes: 6,
  });
  expect(distribution([])).toEqual({ count: 0, p50: null, p95: null, p99: null });
});

it("joins an in-flight observation on stop", async () => {
  const events: string[] = [];
  const stop = periodic(
    1000,
    async (signal) => {
      events.push("start");
      await new Promise<void>((done) =>
        signal.addEventListener("abort", () => done(), { once: true }),
      );
      events.push("end");
    },
    () => {
      throw new Error("unexpected skipped observation");
    },
  );
  await stop();
  expect(events).toEqual(["start", "end"]);
});

it("emits a gap rather than zero for missing metrics and discards backend labels", async () => {
  const dir = await mkdtemp(join(tmpdir(), "keepalive-metrics-"));
  try {
    const config = join(dir, "config.json");
    await writeFile(
      config,
      JSON.stringify({
        endpoint: "http://localhost/api/v1/query",
        queries: { relay: "ready", locks: "missing" },
      }),
    );
    vi.stubGlobal("fetch", async (input: URL) =>
      Response.json({
        status: "success",
        data: {
          resultType: "vector",
          result:
            input.searchParams.get("query") === "ready"
              ? [{ metric: { instance: "private" }, value: [15, "4"] }]
              : [],
        },
      }),
    );
    const rows: Record<string, unknown>[] = [];
    const sampled = Promise.withResolvers<void>();
    const stop = await observeInfrastructure(config, (_, fields) => {
      rows.push(fields);
      if (rows.length === 2) sampled.resolve();
    });
    try {
      await sampled.promise;
    } finally {
      await stop();
    }
    expect(rows).toContainEqual({ name: "relay", value: 4, sourceAtMs: 15_000 });
    expect(rows).toContainEqual({ name: "locks", value: null });
  } finally {
    vi.unstubAllGlobals();
    await rm(dir, { recursive: true, force: true });
  }
});
