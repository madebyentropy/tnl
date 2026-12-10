import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, expect, test } from "vitest";
import { buildEdge, edgeConfiguration, preserveEdgeRelease } from "../scripts/edge-build.ts";
import { siteRelease } from "../scripts/release.ts";
import { wasmBuildFixture } from "./browser-build-fixture.ts";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true })));
});
async function fixture() {
  const directory = await mkdtemp(path.join(tmpdir(), "keepalive-edge-"));
  directories.push(directory);
  const assets = path.join(directory, "original");
  await mkdir(path.join(assets, "hosting/wasm"), { recursive: true });
  const publisherRevision = "b".repeat(40);
  await writeFile(
    path.join(assets, "hosting/wasm/publisher.wasm"),
    wasmBuildFixture(publisherRevision),
  );
  for (const name of ["index.html", "start.html", "app.js", "hosting/worker.js"])
    await writeFile(path.join(assets, name), `pinned ${name}`);
  const release = await siteRelease(assets);
  const manifest = path.join(directory, "release.json");
  await writeFile(manifest, JSON.stringify(release));
  return { manifest, assets, output: path.join(directory, "edge"), publisherRevision, release };
}

test("builds only the edge while preserving every pinned browser asset and bootstrap document", async () => {
  const input = await fixture();
  const release = await preserveEdgeRelease(input);
  expect(release).toEqual(input.release);
  expect(await siteRelease(path.join(input.output, "site"))).toEqual(input.release);
  expect(await readFile(path.join(input.output, "site/start.html"), "utf8")).toBe(
    "pinned start.html",
  );
  const metadata = await buildEdge(release, path.join(input.output, "worker.mjs"));
  expect(Object.keys(metadata.outputs).some((name) => name.endsWith(".wasm"))).toBe(false);
  expect(await readFile(path.join(input.output, "worker.mjs"), "utf8")).toContain(release.id);
  expect(await readdir(path.join(input.output, "site"))).not.toContain("worker.mjs.map");
  const configuration = JSON.parse(await readFile(await edgeConfiguration(input.output), "utf8"));
  expect(configuration).toMatchObject({
    name: "tnl-keepalive",
    main: "worker.mjs",
    assets: { directory: "site" },
    observability: {
      logs: { enabled: true, persist: true },
      traces: { enabled: true, persist: true },
    },
  });
});

test("refuses modified browser bytes or a different publisher revision before creating output", async () => {
  const input = await fixture();
  await expect(
    preserveEdgeRelease({ ...input, publisherRevision: "c".repeat(40) }),
  ).rejects.toThrow("revision");
  await writeFile(path.join(input.assets, "app.js"), "different build");
  await expect(preserveEdgeRelease(input)).rejects.toThrow("manifest");
  await expect(readFile(path.join(input.output, "release.json"))).rejects.toMatchObject({
    code: "ENOENT",
  });
});

test("never overwrites an existing build directory", async () => {
  const input = await fixture();
  await mkdir(input.output);
  await writeFile(path.join(input.output, "keep"), "prior evidence");
  await expect(preserveEdgeRelease(input)).rejects.toMatchObject({ code: "EEXIST" });
  expect(await readFile(path.join(input.output, "keep"), "utf8")).toBe("prior evidence");
});
