import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as z from "zod";

const manifestSchema = z.strictObject({
  schema: z.literal(1),
  revision: z.string().regex(/^[0-9a-f]{40}$/),
  node: z.string(),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
});

export function verifySDKArtifact(
  manifest: unknown,
  bytes: Uint8Array,
  revision: string,
  node: string,
): void {
  const selected = manifestSchema.parse(manifest);
  if (
    selected.revision !== revision ||
    selected.node !== node ||
    selected.sha256 !== createHash("sha256").update(bytes).digest("hex")
  )
    throw new Error("SDK artifact does not match this checkout, toolchain, or checksum");
}

function main() {
  const mode = z.enum(["pack", "restore"]).parse(process.argv[2]);
  const directory = path.resolve(z.string().min(1).parse(process.argv[3]));
  const root = path.resolve(import.meta.dirname, "../..");
  const run = (program: string, args: string[]) =>
    execFileSync(program, args, { cwd: root, encoding: "utf8", timeout: 120_000 });
  if (run("git", ["status", "--porcelain", "--untracked-files=normal"]).trim() !== "")
    throw new Error("SDK artifact reuse requires a clean checkout");
  const revision = run("git", ["rev-parse", "HEAD"]).trim();
  const archive = path.join(directory, "sdk.tar");
  const manifest = path.join(directory, "sdk.json");
  if (mode === "pack") {
    mkdirSync(directory, { recursive: true });
    // tar retains the complete dist tree, including WASM, types, and licenses.
    run("tar", ["-cf", archive, "-C", "packages/ts", "dist"]);
    writeFileSync(
      manifest,
      JSON.stringify({
        schema: 1,
        revision,
        node: process.version,
        sha256: createHash("sha256").update(readFileSync(archive)).digest("hex"),
      }) + "\n",
    );
  } else {
    verifySDKArtifact(
      JSON.parse(readFileSync(manifest, "utf8")) as unknown,
      readFileSync(archive),
      revision,
      process.version,
    );
    // artifacts are downloaded by exact name from this workflow run only.
    rmSync(path.join(root, "packages/ts/dist"), { recursive: true, force: true });
    run("tar", ["-xf", archive, "-C", "packages/ts"]);
  }
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
)
  main();
