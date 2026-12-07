import { expect, it } from "vitest";
import { WASM_PATH, WORKER_PATH, digest, parseRelease, readBytes } from "../src/release.ts";

it("rejects a legacy font asset even when the release digest matches", async () => {
  const encoder = new TextEncoder();
  const bytes = encoder.encode("fixture");
  const content = { size: bytes.byteLength, sha256: await digest(bytes) };
  const assets = ["/index.html", WORKER_PATH, WASM_PATH].map((path) => ({ path, ...content }));
  const manifest = async (entries: typeof assets) => ({
    id: await digest(encoder.encode(JSON.stringify(entries))),
    assets: entries,
  });

  await expect(parseRelease(await manifest(assets))).resolves.toMatchObject({ assets });
  await expect(
    parseRelease(await manifest([...assets, { path: "/unused.woff2", ...content }])),
  ).rejects.toMatchObject({ issues: [{ path: ["assets", 3, "path"] }] });
});

it("joins a canceled body before releasing its reader", async () => {
  const canceling = Promise.withResolvers<void>();
  const canceled = Promise.withResolvers<void>();
  const lifetime = new AbortController();
  const response = new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([1]));
      },
      cancel() {
        canceled.resolve();
        return canceling.promise;
      },
    }),
  );
  const reading = readBytes(response, 10, lifetime.signal);
  const outcome = reading.then(
    () => "complete",
    () => "aborted",
  );
  lifetime.abort();
  await canceled.promise;
  expect(response.body?.locked).toBe(true);
  canceling.resolve();
  expect(await outcome).toBe("aborted");
  expect(response.body?.locked).toBe(false);
});
