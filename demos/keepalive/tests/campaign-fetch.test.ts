import { channel } from "node:diagnostics_channel";
import { createServer } from "node:http";
import { once } from "node:events";
import { TLSSocket } from "node:tls";
import { Socket } from "node:net";
import { createServer as createTCPServer } from "node:net";
import { createServer as createHTTPSServer } from "node:https";
import { spawn } from "node:child_process";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "vitest";
import { campaignFetch } from "./campaign-fetch.ts";
import { cert, key } from "../../../packages/ts/test/fixtures/workload_tls.ts";
import { clientHelloID } from "./campaign-connection.ts";
import * as z from "zod/mini";

const host = { runID: `srun_${"a".repeat(22)}` };
const publish = (name: string, data: object) => channel(`undici:${name}`).publish(data);

test("retains the transport phase and request identity without changing or retrying fetch", async () => {
  const rows: { event: string; fields: object }[] = [];
  const cause = Object.assign(new Error("private endpoint and arbitrary message"), {
    code: "ECONNRESET",
  });
  const signal = new AbortController().signal;
  let calls = 0;
  const get: typeof fetch = async (input, init) => {
    calls++;
    expect(input).toBe("https://private.fixture/path?credential=secret");
    expect(init?.signal).toBe(signal);
    const request = {};
    publish("request:create", { request });
    publish("client:beforeConnect", {});
    publish("request:error", { request, error: cause });
    throw cause;
  };
  const tracing = campaignFetch((event, fields) => rows.push({ event, fields }), get);
  try {
    await expect(
      tracing.fetch("presence", host)("https://private.fixture/path?credential=secret", { signal }),
    ).rejects.toBe(cause);
    expect(calls).toBe(1);
    expect(rows.filter((row) => row.event === "request_trace")).toHaveLength(1);
    expect(rows[0]?.fields).toMatchObject({
      workload: "presence",
      runID: host.runID,
      stage: "connecting",
      status: null,
      outcome: "failed",
      causes: [{ name: "Error", code: "ECONNRESET" }],
    });
    expect(JSON.stringify(rows)).not.toContain("secret");
    expect(JSON.stringify(rows)).not.toContain(cause.message);
  } finally {
    expect(tracing.close()).toEqual({ observationFailures: 0 });
  }
});

test("observes socket reuse, TLS resumption, response identity, and body completion separately", async () => {
  const rows: { event: string; fields: object }[] = [];
  const socket = new TLSSocket(new Socket());
  let connected = false;
  const visitorID = `vc_${"b".repeat(22)}`;
  const get: typeof fetch = async () => {
    const request = {};
    publish("request:create", { request });
    if (!connected) {
      publish("client:beforeConnect", {});
      publish("client:connected", { socket });
      connected = true;
    }
    publish("client:sendHeaders", { request, socket });
    publish("request:headers", {
      request,
      response: {
        statusCode: 200,
        headers: [Buffer.from("tnl-visitor-connection-id"), Buffer.from(visitorID)],
      },
    });
    publish("request:trailers", { request });
    return new Response("ok");
  };
  const tracing = campaignFetch((event, fields) => rows.push({ event, fields }), get);
  try {
    for (let i = 0; i < 2; i++) {
      const response = await tracing.fetch("verification", host)("https://fixture.test");
      expect(await response.text()).toBe("ok");
    }
    const requests = rows.filter((row) => row.event === "request_trace").map((row) => row.fields);
    expect(requests).toHaveLength(2);
    expect(requests[0]).toMatchObject({
      connectionReused: false,
      tlsSessionReused: false,
      visitorID,
      status: 200,
      stage: "response_headers",
      outcome: "complete",
    });
    expect(requests[1]).toMatchObject({
      connectionReused: true,
      tlsSessionReused: false,
      outcome: "complete",
    });
    expect(requests[0]).toHaveProperty("transportReadyMs");
    expect(requests[1]).not.toHaveProperty("transportReadyMs");
  } finally {
    tracing.close();
    socket.destroy();
  }
});

test("real fetch diagnostics retain successful requests and never invent unobserved TLS facts", async () => {
  const rows: { event: string; fields: object }[] = [];
  const server = createServer((_request, response) => response.end("fixture"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fixture has no port");
  const tracing = campaignFetch((event, fields) => rows.push({ event, fields }));
  try {
    const response = await tracing.fetch("verification", host)(`http://127.0.0.1:${address.port}`);
    expect(await response.text()).toBe("fixture");
    const traces = rows.filter((row) => row.event === "request_trace");
    expect(traces).toHaveLength(1);
    expect(traces[0]?.fields).toMatchObject({
      runID: host.runID,
      workload: "verification",
      status: 200,
      outcome: "complete",
    });
    expect(traces[0]?.fields).not.toHaveProperty("tlsSessionReused");
  } finally {
    expect(tracing.close()).toEqual({ observationFailures: 0 });
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("caller deadlines keep their classification and original cause identity", async () => {
  const lifetime = new AbortController();
  const cause = new DOMException("private timeout", "TimeoutError");
  lifetime.abort(cause);
  const rows: object[] = [];
  const tracing = campaignFetch(
    (event, fields) => {
      if (event === "request_trace") rows.push(fields);
    },
    async () => {
      throw cause;
    },
  );
  try {
    await expect(
      tracing.fetch("presence", host)("https://fixture.test", { signal: lifetime.signal }),
    ).rejects.toBe(cause);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ outcome: "deadline", causes: [{ name: "TimeoutError" }] });
  } finally {
    tracing.close();
  }
});

test("real default fetch distinguishes a TLS stall from a post-handshake remote close", async () => {
  const sockets = new Set<Socket>();
  const hellos = new Set<string>();
  const https = createHTTPSServer({ cert, key }, (request, response) => {
    if (request.url === "/reset") request.socket.destroy();
    else response.end("fixture");
  });
  // the fixture retains a TCP connection but never sends a TLS ServerHello.
  const stalled = createTCPServer();
  for (const server of [https, stalled]) {
    server.on("connection", (socket) => {
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    });
    server.listen(0, "localhost");
    await once(server, "listening");
  }
  https.on("keylog", (line: Buffer) => {
    const id = clientHelloID(line);
    if (id) hellos.add(id);
  });
  const address = https.address();
  const stallAddress = stalled.address();
  if (!address || typeof address === "string" || !stallAddress || typeof stallAddress === "string")
    throw new Error("fixture has no ports");
  const directory = await mkdtemp(path.join(tmpdir(), "keepalive-connection-"));
  const ca = path.join(directory, "fixture-ca.pem");
  await writeFile(ca, cert, { mode: 0o600 });
  const source = `
    import {campaignFetch} from ${JSON.stringify(new URL("./campaign-fetch.ts", import.meta.url).pathname)};
    const rows=[], results=[], tracing=campaignFetch((event, fields)=>rows.push({event,...fields}));
    for (const [name, port, route, milliseconds] of [
      ["ok",${address.port},"/",6000],
      ["reset",${address.port},"/reset",6000],
      ["stall",${stallAddress.port},"/",150]
    ]) {
      try {
        const response=await tracing.fetch("verification",${JSON.stringify(host)})(
          "https://localhost:"+port+route,{signal:AbortSignal.timeout(milliseconds)});
        await response.text();
        results.push({name,ok:true});
      } catch {results.push({name,ok:false});}
    }
    const observation=tracing.close();
    process.send({rows,results,observation});
    process.disconnect();
  `;
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], {
    env: { ...process.env, NODE_EXTRA_CA_CERTS: ca },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  let stderr = "";
  child.stdout?.resume();
  child.stderr?.on("data", (bytes: Buffer) => {
    stderr = (stderr + bytes.toString()).slice(-4096);
  });
  const ended = once(child, "exit");
  const timer = setTimeout(() => child.kill("SIGTERM"), 10_000);
  try {
    const [message] = await Promise.race([
      once(child, "message"),
      ended.then(() => {
        throw new Error(`connection fixture exited before reporting: ${stderr}`);
      }),
    ]);
    const result = z
      .object({
        rows: z.array(z.record(z.string(), z.unknown())),
        results: z.array(z.unknown()),
        observation: z.object({ observationFailures: z.int() }),
      })
      .parse(message);
    expect(result.results).toEqual([
      { name: "ok", ok: true },
      { name: "reset", ok: false },
      { name: "stall", ok: false },
    ]);
    expect(result.observation).toEqual({ observationFailures: 0 });
    const requests = result.rows.filter((row) => row.event === "request_trace");
    expect(requests).toHaveLength(3);
    expect(requests[0]).toMatchObject({ outcome: "complete", status: 200 });
    expect(requests[1]).toMatchObject({ outcome: "failed", stage: "request_sent" });
    expect(requests[2]).toMatchObject({
      outcome: "deadline",
      stage: "connecting",
      abortCauses: [{ name: "TimeoutError" }],
    });
    const connections = result.rows.filter((row) => row.event === "connection_trace");
    const stalledConnection = connections.find(
      (row) => row.connectionID === requests[2]?.connectAttemptID,
    );
    expect(stalledConnection).toMatchObject({
      tlsMs: null,
      clientHelloID: null,
      termination: "observer_closed",
    });
    expect(stalledConnection?.tcpMs).toBeTypeOf("number");
    for (const connection of connections.filter((row) => row.tlsMs !== null)) {
      expect(hellos.has(String(connection.clientHelloID))).toBe(true);
      expect(connection.tcpMs).toBeTypeOf("number");
      expect(connection.dnsMs).toBeTypeOf("number");
    }
    expect(JSON.stringify(result.rows)).not.toMatch(/TRAFFIC_SECRET|CLIENT_RANDOM|PRIVATE KEY/);
  } finally {
    clearTimeout(timer);
    for (const socket of sockets) socket.destroy();
    child.kill("SIGTERM");
    await ended;
    await Promise.all(
      [https, stalled].map(
        (server) => new Promise<void>((resolve) => server.close(() => resolve())),
      ),
    );
    await rm(directory, { recursive: true });
  }
}, 15_000);
