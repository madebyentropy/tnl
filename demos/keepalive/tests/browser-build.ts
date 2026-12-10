import * as z from "zod/mini";
import {
  ARTIFACT_PREFIX,
  WASM_PATH,
  WORKER_PATH,
  RELEASE_PATH,
  MAX_MANIFEST_BYTES,
  AssetIntegrityFailure,
  parseRelease,
  readJSON,
  readAssetResponse,
  type Release,
} from "../src/release.ts";

export const browserBuildExpectation = z.strictObject({
  releaseID: z.string().check(z.regex(/^[a-f0-9]{64}$/)),
  publisherRevision: z.string().check(z.regex(/^[a-f0-9]{40}$/)),
});

const messages = {
  "keepalive.browser_build_invalid": "browser assets or publisher build identity are invalid",
  "keepalive.browser_build_mismatch": "deployed browser assets do not match the approved build",
  "keepalive.browser_build_unavailable": "deployed browser build could not be verified",
} as const;
export class BrowserBuildError extends Error {
  readonly code: keyof typeof messages;
  readonly retryable = false;
  constructor(code: keyof typeof messages, cause?: unknown) {
    super(messages[code], { cause });
    this.name = "BrowserBuildError";
    this.code = code;
  }
}

export function browserBuildFailure(cause: unknown) {
  const error =
    cause instanceof BrowserBuildError
      ? cause
      : new BrowserBuildError("keepalive.browser_build_unavailable", cause);
  return {
    code: error.code,
    classification:
      error.code === "keepalive.browser_build_unavailable" ? "unavailable" : "invalid",
    retryable: error.retryable,
    message: error.message,
  };
}

// wasm-opt can remove the executable build-info header. runtime/debug's framed
// module record remains; require that record, not a revision-shaped code string.
export function publisherBuild(bytes: Uint8Array) {
  try {
    const data = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (!data.subarray(0, 8).equals(Buffer.from([0, 97, 115, 109, 1, 0, 0, 0])))
      throw new BrowserBuildError("keepalive.browser_build_invalid");
    const prefix = Buffer.from("3077af0c9274080241e1c107e6d618e6", "hex");
    const suffix = Buffer.from("f932433186182072008242104116d8f2", "hex");
    const start = data.indexOf(prefix);
    const end = data.indexOf(suffix, start + prefix.length);
    if (
      start < 0 ||
      end < start ||
      end - start > 64 * 1024 ||
      data.indexOf(prefix, start + prefix.length) !== -1
    )
      throw new BrowserBuildError("keepalive.browser_build_invalid");
    const lines = data
      .subarray(start + prefix.length, end)
      .toString("utf8")
      .split("\n");
    const setting = (key: string) => {
      const matches = lines.filter((line) => line.startsWith(`build\t${key}=`));
      return matches.length === 1 ? matches[0]?.slice(`build\t${key}=`.length) : undefined;
    };
    const revision = setting("vcs.revision");
    if (
      lines[0] !== "path\tgithub.com/madebyentropy/tnl/packages/ts/wasm" ||
      setting("vcs") !== "git" ||
      setting("vcs.modified") !== "false" ||
      setting("GOOS") !== "js" ||
      setting("GOARCH") !== "wasm" ||
      setting("-tags") !== "tnlsdk,tnlpublisher" ||
      !revision ||
      !/^[a-f0-9]{40}$/.test(revision)
    )
      throw new BrowserBuildError("keepalive.browser_build_invalid");
    return { revision };
  } catch (cause) {
    if (cause instanceof BrowserBuildError) throw cause;
    throw new BrowserBuildError("keepalive.browser_build_invalid", cause);
  }
}

export async function verifyBrowserBuild(
  release: Release,
  expected: z.infer<typeof browserBuildExpectation>,
  origin: string,
  signal: AbortSignal,
  get = fetch,
  artifactOrigin = origin,
) {
  try {
    if (release.id !== expected.releaseID)
      throw new BrowserBuildError("keepalive.browser_build_mismatch");
    const manifest = await get(new URL(RELEASE_PATH, origin), {
      signal,
      redirect: "error",
      cache: "no-store",
    });
    const deployed = await parseRelease(await readJSON(manifest, MAX_MANIFEST_BYTES, signal));
    if (deployed.id !== expected.releaseID)
      throw new BrowserBuildError("keepalive.browser_build_mismatch");
    const read = async (path: string) => {
      const asset = release.assets.find((asset) => asset.path === path);
      if (!asset) throw new BrowserBuildError("keepalive.browser_build_invalid");
      const response = await get(new URL(ARTIFACT_PREFIX + path, artifactOrigin), {
        signal,
        redirect: "error",
        cache: "no-store",
      });
      return { bytes: await readAssetResponse(asset, response, signal), sha256: asset.sha256 };
    };
    const wasm = await read(WASM_PATH);
    const build = publisherBuild(wasm.bytes);
    if (build.revision !== expected.publisherRevision)
      throw new BrowserBuildError("keepalive.browser_build_mismatch");
    const worker = await read(WORKER_PATH);
    const page = await read("/app.js");
    return {
      origin,
      releaseID: release.id,
      publisherRevision: build.revision,
      publisherSHA256: wasm.sha256,
      workerSHA256: worker.sha256,
      pageSHA256: page.sha256,
    };
  } catch (cause) {
    if (cause instanceof BrowserBuildError) throw cause;
    if (cause instanceof AssetIntegrityFailure)
      throw new BrowserBuildError("keepalive.browser_build_invalid", cause);
    throw new BrowserBuildError("keepalive.browser_build_unavailable", cause);
  }
}
