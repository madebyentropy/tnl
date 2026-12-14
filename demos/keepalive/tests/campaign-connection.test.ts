import { createHash } from "node:crypto";
import { Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { expect, test } from "vitest";
import { clientHelloID, observeCampaignConnection } from "./campaign-connection.ts";
import { networkAddressID } from "./connection-diagnostics.ts";

const initiator = { requestID: crypto.randomUUID(), runID: `srun_${"a".repeat(22)}` };

test("hashes only the public client random using ingress's existing correlation format", () => {
  const random = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const expected = createHash("sha256").update(random).digest("hex").slice(0, 32);
  for (const label of ["CLIENT_RANDOM", "SERVER_HANDSHAKE_TRAFFIC_SECRET"]) {
    const line = Buffer.from(`${label} ${random.toString("hex")} private-traffic-secret\n`);
    expect(clientHelloID(line)).toBe(expected);
    expect(line.toString()).toContain("private-traffic-secret");
  }
  for (const line of ["", "x 0 secret", `x ${"z".repeat(64)} secret`, "x".repeat(1024)])
    expect(clientHelloID(Buffer.from(line))).toBeUndefined();
  const invalid = Buffer.from(`CLIENT_RANDOM ${"a".repeat(64)} private-secret`);
  invalid[14] = 0xe1;
  expect(clientHelloID(invalid)).toBeUndefined();
});

test("records DNS, TCP, TLS and close order without copying key material or error text", () => {
  const socket = new TLSSocket(new Socket());
  const rows: object[] = [];
  let gaps = 0;
  let removed = 0;
  const observer = observeCampaignConnection(
    socket,
    initiator,
    (_event, fields) => rows.push(fields),
    () => gaps++,
    () => removed++,
  );
  const random = Buffer.alloc(32, 17);
  socket.emit("lookup", null, "192.0.2.1", 4, "private hostname");
  socket.emit("connectionAttempt", "192.0.2.1", 443, 4);
  socket.emit("connect");
  socket.emit("keylog", Buffer.from(`CLIENT_RANDOM ${random.toString("hex")} private-secret`));
  socket.emit("secureConnect");
  socket.emit("end");
  socket.emit("close", false);
  observer.close();
  expect(rows).toHaveLength(1);
  expect(rows[0]).toMatchObject({
    initiatedByRequestID: initiator.requestID,
    runID: initiator.runID,
    hadError: false,
    termination: "close",
    clientHelloID: createHash("sha256").update(random).digest("hex").slice(0, 32),
    events: [
      { phase: "socket" },
      { phase: "lookup" },
      { phase: "tcp_attempt", family: 4 },
      { phase: "tcp_connected" },
      { phase: "tls_ready" },
      { phase: "remote_end" },
      { phase: "close" },
    ],
  });
  expect(observer.snapshot().dnsMs).toBeTypeOf("number");
  expect(observer.snapshot().tcpMs).toBeTypeOf("number");
  expect(observer.snapshot().tlsMs).toBeTypeOf("number");
  expect(JSON.stringify(rows)).not.toMatch(/private|192\.0\.2|CLIENT_RANDOM/);
  expect(socket.listenerCount("keylog")).toBe(0);
  expect(gaps).toBe(0);
  expect(removed).toBe(1);
  socket.destroy();
});

test("retains failed address attempts and unknown TLS without closing the measured socket", () => {
  const socket = new Socket();
  const rows: object[] = [];
  const observer = observeCampaignConnection(
    socket,
    initiator,
    (_event, fields) => rows.push(fields),
    () => {},
    () => {},
  );
  const error = Object.assign(new Error("private endpoint detail"), { code: "ECONNREFUSED" });
  socket.emit("connectionAttempt", "::1", 443, 6);
  socket.emit("connectionAttemptFailed", "::1", 443, 6, error);
  socket.emit("connectionAttempt", "127.0.0.1", 443, 4);
  socket.emit("connect");
  observer.close();
  expect(socket.destroyed).toBe(false);
  expect(rows[0]).toMatchObject({
    tlsMs: null,
    clientHelloID: null,
    clientHelloIDSource: "unavailable",
    preTLSCorrelationAvailable: false,
    hadError: null,
    termination: "observer_closed",
    events: [
      { phase: "socket" },
      { phase: "tcp_attempt", family: 6 },
      { phase: "tcp_attempt_failed", causes: [{ name: "Error", code: "ECONNREFUSED" }] },
      { phase: "tcp_attempt", family: 4 },
      { phase: "tcp_connected" },
      { phase: "observer_closed" },
    ],
  });
  expect(JSON.stringify(rows)).not.toContain("private");
  socket.destroy();
});

test("bounds repeated socket observations and still identifies termination", () => {
  const socket = new Socket();
  const rows: object[] = [];
  const observer = observeCampaignConnection(
    socket,
    initiator,
    (_event, fields) => rows.push(fields),
    () => {},
    () => {},
  );
  for (let i = 0; i < 100; i++) socket.emit("connectionAttempt", "127.0.0.1", 443, 4);
  observer.close();
  expect(rows[0]).toMatchObject({ termination: "observer_closed", suppressed: 86 });
  expect(observer.snapshot().events).toHaveLength(16);
  socket.destroy();
});

test("retains the TCP tuple needed to match passive evidence before TLS emits a keylog event", () => {
  const socket = new TLSSocket(new Socket());
  const fields = {
    localPort: 40000,
    remotePort: 443,
    remoteAddress: "2001:db8:0:0::1",
  };
  for (const key of ["localPort", "remotePort", "remoteAddress"] as const)
    Object.defineProperty(socket, key, { configurable: true, get: () => fields[key] });
  const observer = observeCampaignConnection(
    socket,
    initiator,
    () => {},
    () => {},
    () => {},
  );
  socket.emit("connect");
  socket.emit("close", true);
  fields.localPort = 0;
  fields.remotePort = 0;
  fields.remoteAddress = "private.invalid";
  expect(observer.snapshot()).toMatchObject({
    clientHelloID: null,
    tlsMs: null,
    endpoint: {
      localPort: 40000,
      remotePort: 443,
      family: 6,
      remoteAddressID: networkAddressID("2001:db8::1"),
    },
  });
  expect(JSON.stringify(observer.snapshot())).not.toMatch(/2001:|private/);
  expect(networkAddressID("2001:db8:0:0::1")).toBe(networkAddressID("2001:db8::1"));
  expect(networkAddressID("private.invalid")).toBeUndefined();
  socket.destroy();
});
