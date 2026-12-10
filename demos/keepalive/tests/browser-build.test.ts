import { expect, test } from "vitest";
import { digest } from "../src/release.ts";
import {
  BrowserBuildError,
  browserBuildFailure,
  publisherBuild,
  verifyBrowserBuild,
} from "./browser-build.ts";

const revision = "b".repeat(40);
const prefix = Buffer.from("3077af0c9274080241e1c107e6d618e6", "hex");
const suffix = Buffer.from("f932433186182072008242104116d8f2", "hex");
const wasm = (settings = "") =>
  Buffer.concat([
    Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
    prefix,
    Buffer.from(
      "path\tgithub.com/madebyentropy/tnl/packages/ts/wasm\n" +
        "build\tGOOS=js\nbuild\tGOARCH=wasm\nbuild\t-tags=tnlsdk,tnlpublisher\n" +
        `build\tvcs=git\nbuild\tvcs.revision=${revision}\nbuild\tvcs.modified=false\n${settings}`,
    ),
    suffix,
  ]);

test("reads the framed Go module identity retained by wasm-opt", () => {
  expect(publisherBuild(wasm())).toEqual({ revision });
});

test("rejects absent, truncated, duplicate, dirty, and ambiguous build identities", () => {
  for (const bytes of [
    Buffer.from(`build\tvcs.revision=${revision}`),
    wasm().subarray(0, -1),
    Buffer.concat([wasm(), prefix]),
    wasm("build\tvcs.modified=true\n"),
    wasm(`build\tvcs.revision=${"c".repeat(40)}\n`),
    Buffer.from(wasm().toString("latin1").replace("GOARCH=wasm", "GOARCH=arm6"), "latin1"),
  ])
    expect(() => publisherBuild(bytes)).toThrow(BrowserBuildError);
});

test("pins manifest, actual WASM revision, and both downloaded asset hashes", async () => {
  const bytes = wasm();
  const worker = new TextEncoder().encode("fixture worker");
  const assets = await Promise.all(
    [
      { path: "/hosting/wasm/publisher.wasm", bytes },
      { path: "/hosting/worker.js", bytes: worker },
      { path: "/index.html", bytes: worker },
      { path: "/app.js", bytes: worker },
    ].map(async (asset) => ({
      path: asset.path,
      size: asset.bytes.length,
      sha256: await digest(asset.bytes),
    })),
  );
  const release = {
    id: await digest(new TextEncoder().encode(JSON.stringify(assets))),
    assets,
  };
  const expected = { releaseID: release.id, publisherRevision: revision };
  let calls = 0;
  let corrupt = false;
  const get: typeof fetch = async (input) => {
    calls++;
    if (String(input).endsWith("/__keepalive/release")) return Response.json(release);
    const isWasm = String(input).endsWith(".wasm");
    return new Response(isWasm ? bytes : corrupt ? worker.slice().fill(0) : worker);
  };
  const check = (pin = expected) =>
    verifyBrowserBuild(release, pin, "https://fixture.test", new AbortController().signal, get);
  expect(await check()).toMatchObject({
    releaseID: release.id,
    publisherRevision: revision,
    publisherSHA256: release.assets[0]?.sha256,
    workerSHA256: release.assets[1]?.sha256,
  });
  expect(calls).toBe(4);
  await expect(check({ ...expected, releaseID: "d".repeat(64) })).rejects.toMatchObject({
    code: "keepalive.browser_build_mismatch",
  });
  expect(calls).toBe(4);
  await expect(check({ ...expected, publisherRevision: "d".repeat(40) })).rejects.toMatchObject({
    code: "keepalive.browser_build_mismatch",
  });
  expect(calls).toBe(6);
  corrupt = true;
  await expect(check()).rejects.toMatchObject({ code: "keepalive.browser_build_invalid" });
});

test("build reporting preserves the cause, avoids retries, and keeps private data out", async () => {
  const cause = new Error("fixture private response and credentials");
  const error = new BrowserBuildError("keepalive.browser_build_unavailable", cause);
  expect(error.cause).toBe(cause);
  expect(browserBuildFailure(error)).toEqual({
    code: "keepalive.browser_build_unavailable",
    classification: "unavailable",
    retryable: false,
    message: "deployed browser build could not be verified",
  });
  expect(
    browserBuildFailure(new BrowserBuildError("keepalive.browser_build_mismatch")),
  ).toMatchObject({
    classification: "invalid",
    retryable: false,
  });
  expect(JSON.stringify(browserBuildFailure(cause))).not.toContain(cause.message);
});
