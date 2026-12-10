import { createServer } from "node:http";
import { once } from "node:events";
import { gzipSync } from "node:zlib";
import { expect, it } from "vitest";
import { digest } from "../src/release.ts";
import { readerConnections, readerOpen, type ReaderTransfer } from "./reader-load.ts";
import { vi } from "vitest";

const expectedRun = `srun_${"a".repeat(22)}`;
const actualRun = `srun_${"b".repeat(22)}`;

it("verifies compressed bytes and makes connection reuse observable", async () => {
  const bytes = new TextEncoder().encode("fixed release\n".repeat(100));
  const asset = { path: "/app.js", size: bytes.length, sha256: await digest(bytes) };
  let mode: "ok" | "corrupt" | "unavailable" = "ok";
  const requestIDs: unknown[] = [];
  const server = createServer((req, res) => {
    requestIDs.push(req.headers["x-keepalive-request"]);
    res.writeHead(mode === "unavailable" ? 503 : 200, {
      "Content-Encoding": "gzip",
      "X-Keepalive-Run": expectedRun,
      "Server-Timing": 'keepalive;desc="bounded%20path"',
      "Tnl-Service-Run-Id": expectedRun,
      "Tnl-Visitor-Connection-Id": `vc_${"c".repeat(22)}`,
      "Tnl-Ingress-Region": "aws:us-west-1",
      "Tnl-Relay-Region": "aws:us-east-1",
      "Tnl-Ingress-Relay-Transport": "quic",
      "Tnl-Publisher-Transport": "wss",
    });
    res.end(gzipSync(mode === "corrupt" ? bytes.slice().fill(1) : bytes));
  });
  const listening = once(server, "listening");
  server.listen(0, "127.0.0.1");
  await listening;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fixture has no port");
  const url = new URL(`http://127.0.0.1:${address.port}`);
  const connections = readerConnections(true, 1);
  const samples: ReaderTransfer[] = [];
  const open = () =>
    readerOpen(
      connections,
      url,
      [asset],
      new AbortController().signal,
      (sample) => samples.push(sample),
      expectedRun,
    );
  try {
    expect((await open()).ok).toBe(true);
    expect((await open()).ok).toBe(true);
    expect(samples[0]?.reused).toBe(false);
    expect(samples[1]?.reused).toBe(true);
    const warnings = vi.spyOn(process, "emitWarning");
    for (let i = 0; i < 15; i++) expect((await open()).ok).toBe(true);
    expect(warnings).not.toHaveBeenCalled();
    expect(samples[0]?.decodedBytes).toBe(bytes.length);
    expect(samples[0]?.encodedBodyBytes).toBeLessThan(bytes.length);
    expect(samples[0]?.requestID).toBe(requestIDs[0]);
    expect(new Set(requestIDs).size).toBe(requestIDs.length);
    expect(samples[0]?.serverTiming).toBe('keepalive;desc="bounded%20path"');
    expect(samples[0]?.route).toMatchObject({
      source: "native_headers",
      ingressRegion: "aws:us-west-1",
      relayRegion: "aws:us-east-1",
      ingressRelayTransport: "quic",
      publisherTransport: "wss",
    });
    mode = "corrupt";
    expect(await open()).toMatchObject({ ok: false, reason: "integrity" });
    mode = "unavailable";
    expect(await open()).toMatchObject({ ok: false, reason: "upstream_status" });
    expect(samples.at(-1)?.route?.relayRegion).toBe("aws:us-east-1");
  } finally {
    connections.close();
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
});

it("keeps the six-second page budget shared across HTML and script", async () => {
  const signalSamples: AbortSignal[] = [];
  const signal = new AbortController().signal;
  const record: ReaderTransfer[] = [];
  const timeout = vi.spyOn(AbortSignal, "timeout");
  const asset = { path: "/index.html", size: 1, sha256: "a".repeat(64) };
  const connections = {
    transfer: vi.fn(
      async (_origin: URL, _asset: typeof asset, path: string, lifetime: AbortSignal) => {
        signalSamples.push(lifetime);
        return {
          requestID: crypto.randomUUID(),
          path,
          status: 200,
          reused: false,
          tcpMs: null,
          tlsMs: null,
          tlsResumed: null,
          headersMs: 1,
          totalMs: 1,
          encodedBodyBytes: 1,
          decodedBytes: 1,
          ok: true,
          reason: "verified",
          errorCode: null,
          runID: null,
          serverTiming: null,
        };
      },
    ),
    close: () => {},
  };
  try {
    expect(
      await readerOpen(
        connections,
        new URL("https://fixture.test"),
        [asset, { ...asset, path: "/app.js" }],
        signal,
        (sample) => record.push(sample),
      ),
    ).toMatchObject({ ok: true });
    expect(timeout).toHaveBeenCalledExactlyOnceWith(6_000);
    expect(signalSamples).toHaveLength(2);
    expect(signalSamples[0]).toBe(signalSamples[1]);
    expect(record.map((sample) => sample.path)).toEqual(["/", "/app.js"]);
  } finally {
    timeout.mockRestore();
  }
});

it("distinguishes a request deadline from owner cancellation", async () => {
  const connections = readerConnections(false, 1);
  try {
    const asset = { path: "/app.js", size: 1, sha256: "a".repeat(64) };
    expect(
      await connections.transfer(
        new URL("http://127.0.0.1:1"),
        asset,
        asset.path,
        AbortSignal.abort(new DOMException("deadline", "TimeoutError")),
      ),
    ).toMatchObject({ ok: false, reason: "deadline" });
  } finally {
    connections.close();
  }
});

it("fresh mode closes sockets, rejects changed runs, and joins canceled reads", async () => {
  const bytes = new Uint8Array([1]);
  const asset = { path: "/app.js", size: 1, sha256: await digest(bytes) };
  let mode: "ok" | "stall" = "ok";
  const server = createServer((_req, res) => {
    res.writeHead(200, { "X-Keepalive-Run": actualRun });
    if (mode === "ok") res.end(bytes);
    else res.flushHeaders();
  });
  const listening = once(server, "listening");
  server.listen(0, "127.0.0.1");
  await listening;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fixture has no port");
  const url = new URL(`http://127.0.0.1:${address.port}`);
  const connections = readerConnections(false, 1);
  try {
    const signal = new AbortController().signal;
    expect((await connections.transfer(url, asset, asset.path, signal)).reused).toBe(false);
    expect((await connections.transfer(url, asset, asset.path, signal)).reused).toBe(false);
    expect(await connections.transfer(url, asset, asset.path, signal, "other")).toMatchObject({
      ok: false,
      reason: "service_run_changed",
    });
    mode = "stall";
    const abort = new AbortController();
    const pending = connections.transfer(url, asset, asset.path, abort.signal);
    abort.abort();
    expect(await pending).toMatchObject({ ok: false, reason: "canceled" });
  } finally {
    connections.close();
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
});
