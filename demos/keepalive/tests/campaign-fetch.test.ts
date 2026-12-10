import { channel } from "node:diagnostics_channel";
import { createServer } from "node:http";
import { once } from "node:events";
import { TLSSocket } from "node:tls";
import { Socket } from "node:net";
import { expect, test } from "vitest";
import { campaignFetch } from "./campaign-fetch.ts";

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
