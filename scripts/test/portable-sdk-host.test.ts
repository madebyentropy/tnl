import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "vitest";
import { startPortableWorker } from "./portable-sdk-host.ts";

test("workerd readiness owns a real loopback listener and joins normal and crash shutdown", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "tnl-worker-host-"));
  try {
    const config = path.join(directory, "worker.capnp");
    await writeFile(
      config,
      `
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "fixture", worker = (
    modules = [(name = "worker.js", esModule = "export default {fetch() {return new Response('ready')}};")],
    compatibilityDate = "2026-10-31"
  ))],
  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "fixture")]
);
`,
    );
    for (const crash of [false, true]) {
      const lifetime = new AbortController();
      const worker = await startPortableWorker(directory, config, lifetime.signal, (text) => text);
      try {
        const response = await fetch(`http://127.0.0.1:${worker.port}`, {
          signal: AbortSignal.timeout(5_000),
        });
        expect(await response.text()).toBe("ready");
      } finally {
        await worker.close(crash);
        await worker.close();
      }
      await expect(
        fetch(`http://127.0.0.1:${worker.port}`, { signal: AbortSignal.timeout(1_000) }),
      ).rejects.toThrow();
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("workerd rejects canceled startup and reports redacted startup failure after joining", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "tnl-worker-host-"));
  try {
    const cause = new Error("owner stopped");
    await expect(
      startPortableWorker(directory, "missing", AbortSignal.abort(cause), () => "redacted"),
    ).rejects.toBe(cause);
    await expect(
      startPortableWorker(directory, "missing", new AbortController().signal, () => "redacted"),
    ).rejects.toThrow("redacted");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
