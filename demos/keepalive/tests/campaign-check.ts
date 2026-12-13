// loopback qualification of the remote program and its stdin-owned lifetime.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";
import { digest } from "../src/release.ts";
import { campaignPlan } from "./campaign.ts";

const bodies = new Map([
  ["/index.html", "<p>campaign loopback</p>"],
  ["/app.js", "/* verified campaign script */".repeat(100)],
  ["/hosting/worker.js", "/* fixture */"],
  ["/hosting/wasm/publisher.wasm", "fixture wasm"],
]);
const assets = await Promise.all(
  [...bodies].map(async ([path, text]) => ({
    path,
    size: Buffer.byteLength(text),
    sha256: await digest(new TextEncoder().encode(text)),
  })),
);
const release = { id: await digest(new TextEncoder().encode(JSON.stringify(assets))), assets };
const hit = Promise.withResolvers<void>();
let hold = false;
const server = createServer((req, res) => {
  const text = bodies.get(req.url === "/" ? "/index.html" : (req.url ?? ""));
  if (!text) {
    res.writeHead(404).end();
    return;
  }
  if (hold) {
    hit.resolve();
    return;
  }
  res.writeHead(200, { "Content-Encoding": "gzip" });
  res.end(gzipSync(text));
});
const listening = once(server, "listening");
server.listen(0, "127.0.0.1");
await listening;
const address = server.address();
assert(address && typeof address !== "string");
const origin = `http://127.0.0.1:${address.port}`;
const result = await build({
  entryPoints: [new URL("./campaign-reader.ts", import.meta.url).pathname],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node24",
  minify: true,
  write: false,
  banner: {
    js: `globalThis.fetch = async (url) => Response.json({
    path: { schema: 1, challenge: new URL(url).searchParams.get("challenge"),
      releaseID: ${JSON.stringify(release.id)}, runID: "srun_aaaaaaaaaaaaaaaaaaaaaa",
       accessPath: "public", ingressRegion: "aws:us-east-1",
       toPublisher: { delivery: "relay", observedAt: new Date().toISOString(),
         relayRegion: "aws:us-west-1", ingressRelayTransport: "quic",
          relayPublisherTransport: "wss", slot: 0 },
        fromPublisher: { delivery: "relay", observedAt: new Date().toISOString(),
          relayRegion: "aws:us-east-1", ingressRelayTransport: "wss",
          relayPublisherTransport: "wss", slot: 1 } },
    host: "fixture.test", edge: null, attempts: 1, elapsedMs: 1
  });`,
  },
  plugins: [
    {
      name: "loopback-transport",
      setup(builder) {
        builder.onLoad({ filter: /\/reader-load\.ts$/ }, async ({ path }) => {
          const source = await readFile(path, "utf8");
          const original = "const url = new URL(path, origin);";
          assert(
            source.includes(original),
            "loopback adapter must replace only the network destination",
          );
          return {
            contents: source.replace(
              original,
              `const url = new URL(path, ${JSON.stringify(origin)});`,
            ),
            loader: "ts",
          };
        });
      },
    },
  ],
});
const code = result.outputFiles[0]?.text;
assert(code);
const config = {
  schema: 1,
  site: "https://keepthisalive.com",
  release: release.id,
  serverDigest: `sha256:${"a".repeat(64)}`,
  maxArrivals: 100,
  maxDecodedBytes: 1_000_000,
  concurrencyPerReader: 8,
  connections: "reuse",
  stages: [{ rate: 5, seconds: 2 }],
  readers: [
    { id: "i-00000000000000001", region: "us-east-1", weight: 1 },
    { id: "i-00000000000000002", region: "us-west-1", weight: 1 },
  ],
};
type Row = {
  event: string;
  complete?: boolean;
  passed?: boolean;
  scheduled?: number;
  successful?: number;
};
function worker(reader: string, startAt: number) {
  const child = spawn(process.execPath, ["--input-type=module", "-e", code ?? ""], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const ended = new Promise<void>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code) =>
      code === 0 ? resolve() : reject(new Error("remote reader failed")),
    );
  });
  const rows: Row[] = [];
  const observed = (async () => {
    for await (const line of createInterface({ input: child.stdout })) {
      const row: Row = JSON.parse(line);
      rows.push(row);
      if (row.event === "ready") child.stdin.write(JSON.stringify(startAt) + "\n");
    }
  })();
  child.stdin.write(JSON.stringify({ config, release, reader }) + "\n");
  return { child, rows, joined: Promise.all([ended, observed]) };
}
try {
  const start = Date.now() + 1_000;
  const readers = config.readers.map((r) => worker(r.id, start));
  await Promise.all(readers.map((r) => r.joined));
  for (const r of readers)
    assert(r.rows.some((row) => row.event === "end" && row.complete && row.passed));
  const stages = readers.flatMap((r) => r.rows.filter((row) => row.event === "stage_result"));
  const expected = campaignPlan(config, release).arrivals;
  assert.equal(
    stages.reduce((sum, row) => sum + (row.scheduled ?? 0), 0),
    expected,
  );
  assert.equal(
    stages.reduce((sum, row) => sum + (row.successful ?? 0), 0),
    expected,
  );
  hold = true;
  const canceled = worker(config.readers[0]?.id ?? "", Date.now() + 500);
  await hit.promise;
  canceled.child.stdin.end();
  await canceled.joined;
  assert(canceled.rows.some((row) => row.event === "end" && row.complete === false));
  console.log(
    "remote readers verified aggregate arrivals, pinned bytes, and joined stdin-loss cancellation",
  );
} finally {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
}
