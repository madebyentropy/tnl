import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as z from "zod";
import { buildGoWasm } from "../build/go-wasm.ts";

const roles = ["connector", "publisher"] as const;
type Role = (typeof roles)[number];
const manifestSchema = z.strictObject({
  schema: z.literal(1),
  revision: z.string().regex(/^[a-f0-9]{40}$/),
  go: z.string(),
  optimizer: z.string(),
  goflags: z.string(),
  experiment: z.string(),
  gowasm: z.string(),
  files: z.strictObject({
    connector: z.string().regex(/^[a-f0-9]{64}$/),
    publisher: z.string().regex(/^[a-f0-9]{64}$/),
  }),
});
type Inputs = Omit<z.output<typeof manifestSchema>, "schema" | "files">;
const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

function inputs(root: string): Inputs {
  const run = (program: string, args: string[]) =>
    execFileSync(program, args, { cwd: root, encoding: "utf8", timeout: 30_000 }).trim();
  if (run("git", ["status", "--porcelain", "--untracked-files=normal"]) !== "")
    throw new Error("portable fixture build reuse requires a clean checkout");
  return {
    revision: run("git", ["rev-parse", "HEAD"]),
    go: run("go", ["version"]),
    optimizer: run("wasm-opt", ["--version"]),
    goflags: run("go", ["env", "GOFLAGS"]),
    experiment: run("go", ["env", "GOEXPERIMENT"]),
    gowasm: run("go", ["env", "GOWASM"]),
  };
}

export function verifyPortableBuild(
  manifest: unknown,
  expected: Inputs,
  files: Record<Role, Uint8Array>,
): void {
  const value = manifestSchema.parse(manifest);
  if (
    Object.entries(expected).some(([key, entry]) => Reflect.get(value, key) !== entry) ||
    roles.some((role) => value.files[role] !== digest(files[role]))
  )
    throw new Error("portable fixture build does not match this checkout, toolchain, or checksum");
}

async function checkedFiles(root: string, directory: string) {
  const expected = inputs(root);
  const manifest = path.join(directory, "build.json");
  const info = await lstat(manifest);
  if (!info.isFile() || info.size > 16_384)
    throw new Error("portable fixture manifest must be a bounded regular file");
  const files = { connector: new Uint8Array(), publisher: new Uint8Array() };
  for (const role of roles) {
    const file = path.join(directory, `${role}.wasm`);
    const info = await lstat(file);
    if (!info.isFile() || info.size < 8 || info.size > 128 << 20)
      throw new Error("portable fixture WASM must be a bounded regular file");
    files[role] = await readFile(file);
  }
  verifyPortableBuild(JSON.parse(await readFile(manifest, "utf8")), expected, files);
  return files;
}

export async function fixtureWasm(
  root: string,
  directory: string | undefined,
  outputs: Partial<Record<Role, string>>,
  signal: AbortSignal,
): Promise<void> {
  signal.throwIfAborted();
  if (directory !== undefined) {
    const files = await checkedFiles(root, directory);
    for (const role of roles) {
      const output = outputs[role];
      if (output !== undefined) {
        signal.throwIfAborted();
        await writeFile(output, files[role], { flag: "wx", mode: 0o600 });
      }
    }
    return;
  }
  for (const role of roles) {
    const output = outputs[role];
    if (output !== undefined)
      await buildGoWasm({ cwd: root, tags: `tnlwasmtest,tnlsdk,tnl${role}`, output, signal });
  }
}

async function main() {
  const mode = z.enum(["prepare", "verify"]).parse(process.argv[2]);
  const directory = path.resolve(z.string().min(1).parse(process.argv[3]));
  const root = path.resolve(import.meta.dirname, "../..");
  if (mode === "verify") {
    await checkedFiles(root, directory);
    return;
  }
  const expected = inputs(root);
  await mkdir(path.dirname(directory), { recursive: true });
  await mkdir(directory);
  try {
    await fixtureWasm(
      root,
      undefined,
      Object.fromEntries(roles.map((role) => [role, path.join(directory, `${role}.wasm`)])),
      AbortSignal.timeout(10 * 60_000),
    );
    const files = {
      connector: digest(await readFile(path.join(directory, "connector.wasm"))),
      publisher: digest(await readFile(path.join(directory, "publisher.wasm"))),
    };
    if (JSON.stringify(inputs(root)) !== JSON.stringify(expected))
      throw new Error("portable fixture inputs changed during compilation");
    await writeFile(
      path.join(directory, "build.json"),
      JSON.stringify({ schema: 1, ...expected, files }) + "\n",
    );
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
)
  await main();
