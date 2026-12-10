import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { createServer, type Socket } from "node:net";
import { createInterface } from "node:readline";
import * as z from "zod/mini";
import { campaignFetch } from "./campaign-fetch.ts";
import { packetClientHelloID } from "./campaign-packets.ts";

const capture = process.argv[2];
assert(capture);
const row = z.record(z.string(), z.unknown());
type Row = z.infer<typeof row>;
const observed: Row[] = [];
const traces: Row[] = [];
const ready = Promise.withResolvers<void>();
const witnessed = Promise.withResolvers<Row>();
const received = Promise.withResolvers<Buffer>();
const connectionEnded = Promise.withResolvers<void>();
const sockets = new Set<Socket>();
const server = createServer((socket) => {
  sockets.add(socket);
  socket.on("error", () => {});
  socket.once("close", () => sockets.delete(socket));
  let prefix: Buffer = Buffer.alloc(0);
  const inspect = (bytes: Buffer) => {
    prefix = Buffer.concat([prefix, bytes.subarray(0, 96 - prefix.length)]);
    if (packetClientHelloID(prefix) !== undefined) {
      socket.off("data", inspect);
      received.resolve(prefix);
    }
  };
  socket.on("data", inspect);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const address = server.address();
assert(address && typeof address !== "string");
const config = "/tmp/packet-capture.json";
await writeFile(
  config,
  JSON.stringify({
    id: "loopback-client",
    interface: "lo",
    port: address.port,
    peers: [{ id: "loopback-endpoint", address: "127.0.0.1" }],
    seconds: 10,
    maxFlows: 32,
    maxEvents: 1000,
  }),
  { mode: 0o600, flag: "wx" },
);
const child = spawn(process.execPath, [capture, "--config", config, "--approve-passive-capture"], {
  stdio: ["ignore", "pipe", "inherit"],
});
const exited = once(child, "close");
void exited.then(() => {
  ready.resolve();
  witnessed.resolve({});
  received.resolve(Buffer.alloc(0));
  connectionEnded.resolve();
});
const output = createInterface({ input: child.stdout, crlfDelay: Infinity });
const reader = (async () => {
  for await (const line of output) {
    const value = row.parse(JSON.parse(line));
    observed.push(value);
    if (value.event === "capture_ready") ready.resolve();
    if (value.event === "tcp_client_hello") witnessed.resolve(value);
  }
})();
const deadline = setTimeout(() => {
  child.kill("SIGTERM");
  for (const socket of sockets) socket.destroy();
}, 15_000);
const tracing = campaignFetch((event, fields) => {
  traces.push({ event, ...fields });
  if (event === "connection_trace") connectionEnded.resolve();
});
try {
  await ready.promise;
  assert(observed.some((value) => value.event === "capture_ready"));
  const signal = AbortSignal.timeout(250);
  await assert.rejects(
    tracing.fetch("verification", { runID: `srun_${"a".repeat(22)}` })(
      `https://127.0.0.1:${address.port}`,
      { signal },
    ),
  );
  const packet = await witnessed.promise;
  const bytes = await received.promise;
  assert.equal(typeof packet.clientHelloID, "string");
  assert.equal(packet.clientHelloID, packetClientHelloID(bytes));
  const failed = traces.find((trace) => trace.event === "request_trace");
  assert.equal(failed?.outcome, "deadline");
  assert.equal(failed.stage, "connecting");
  for (const socket of sockets) socket.destroy();
  await connectionEnded.promise;
  child.kill("SIGINT");
  const [code] = await exited;
  await reader;
  const observation = tracing.close();
  assert.equal(observation.observationFailures, 0);
  const connection = traces.find((trace) => trace.event === "connection_trace");
  assert(connection);
  assert.equal(connection.clientHelloID, null);
  assert.equal(connection.tlsMs, null);
  const endpoint = row.parse(connection.endpoint);
  assert.equal(packet.clientPort, endpoint.localPort);
  assert.equal(packet.serverAddressID, endpoint.remoteAddressID);
  assert.equal(code, 0, "passive capture did not finish completely");
  const end = observed.find((value) => value.event === "capture_end");
  assert.equal(end?.droppedByKernel, 0);
  assert.equal(end?.incomplete, false);
  assert.equal(observed.filter((value) => value.event === "tcp_client_hello").length, 1);
  assert(!JSON.stringify(observed).includes("127.0.0.1"));
  console.log(
    JSON.stringify({
      event: "early_client_hello_capture_verified",
      requestOutcome: failed.outcome,
      clientKeylogID: connection.clientHelloID,
      packetClientHelloID: packet.clientHelloID,
      tupleMatched: true,
      capture: end,
      scope: "loopback mechanism proof, not a production root-cause reproduction",
    }),
  );
} finally {
  clearTimeout(deadline);
  tracing.close();
  child.kill("SIGTERM");
  for (const socket of sockets) socket.destroy();
  await Promise.all([
    exited,
    reader,
    new Promise<void>((resolve) => server.close(() => resolve())),
  ]);
}
