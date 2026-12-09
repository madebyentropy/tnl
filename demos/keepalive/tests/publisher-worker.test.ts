import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { build } from "esbuild";
import { expect, test } from "vitest";
import * as z from "zod/mini";
import { digest } from "../src/release.ts";

test("the publisher worker consumes host updates, records reads, and joins stdin-loss cancellation", async () => {
  const files = new Map([
    ["/index.html", "<h1>fixture</h1>"],
    ["/app.js", "/* fixture */"],
    ["/hosting/worker.js", "/* fixture */"],
    ["/hosting/wasm/publisher.wasm", "fixture"],
  ]);
  const assets = await Promise.all(
    [...files].map(async ([path, text]) => ({
      path,
      size: Buffer.byteLength(text),
      sha256: await digest(new TextEncoder().encode(text)),
    })),
  );
  const release = { id: await digest(new TextEncoder().encode(JSON.stringify(assets))), assets };
  const server = createServer((request, response) => {
    const text = files.get(request.url === "/" ? "/index.html" : (request.url ?? ""));
    response.writeHead(text === undefined ? 404 : 200);
    response.end(text);
  });
  const listening = once(server, "listening");
  server.listen(0, "127.0.0.1");
  await listening;
  const address = server.address();
  assert(address && typeof address !== "string");
  const origin = `http://127.0.0.1:${address.port}`;
  try {
    const built = await build({
      entryPoints: [new URL("./publisher-load-worker.ts", import.meta.url).pathname],
      bundle: true,
      platform: "node",
      format: "esm",
      target: "node24",
      minify: true,
      write: false,
      plugins: [
        {
          name: "loopback-reader",
          setup(builder) {
            builder.onLoad({ filter: /\/reader-load\.ts$/ }, async ({ path }) => {
              const source = await readFile(path, "utf8");
              const original = "const url = new URL(path, origin);";
              assert(source.includes(original));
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
    const code = built.outputFiles[0]?.text;
    assert(code);
    const child = spawn(process.execPath, ["--input-type=module", "-e", code], {
      stdio: ["pipe", "pipe", "inherit"],
      timeout: 5_000,
    });
    const joined = new Promise<void>((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code) =>
        code === 0 ? resolve() : reject(new Error("publisher worker did not join")),
      );
    });
    const rowSchema = z.object({
      event: z.string(),
      totals: z.optional(z.object({ successful: z.number() })),
    });
    const rows: z.infer<typeof rowSchema>[] = [];
    const observed = (async () => {
      for await (const line of createInterface({ input: child.stdout })) {
        const parsed = rowSchema.parse(JSON.parse(line));
        rows.push(parsed);
        if (parsed.event === "reader_arrival") child.stdin.end();
      }
    })();
    child.stdin.write(
      JSON.stringify({
        id: "fixture",
        region: "us-east-1",
        release,
        audience: 0,
        audienceRampSeconds: 600,
        readerRate: 5,
        startAt: Date.now() + 100,
        endsAt: Date.now() + 60_000,
        certificateFingerprint: "a".repeat(64),
      }) + "\n",
    );
    child.stdin.write(JSON.stringify({ hosts: [], closed: ["srun_fixture"] }) + "\n");
    try {
      await Promise.all([joined, observed]);
      expect(rows.some((row) => row.event === "reader_transfer")).toBe(true);
      expect(rows.find((row) => row.event === "end")?.totals?.successful).toBeGreaterThan(0);
      expect(rows.some((row) => row.event === "worker_failed")).toBe(false);
    } finally {
      child.stdin.end();
      child.kill("SIGTERM");
      await Promise.allSettled([joined, observed]);
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve())),
    );
  }
}, 10_000);
