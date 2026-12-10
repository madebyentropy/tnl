import { cp, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { build, transform } from "esbuild";
import * as z from "zod/mini";
import { parseRelease, WASM_PATH, type Release } from "../src/release.ts";
import { publisherBuild } from "../tests/browser-build.ts";
import { hostWordsEsbuild } from "./host-words.ts";
import { siteRelease } from "./release.ts";

const demo = path.resolve(import.meta.dirname, "..");

export async function buildEdge(release: Release, outfile: string, sdkDirectory?: string) {
  const edge = await build({
    absWorkingDir: demo,
    bundle: true,
    format: "esm",
    minify: true,
    plugins: [hostWordsEsbuild],
    entryPoints: ["src/edge/worker.ts"],
    outfile,
    // keep exception maps outside the public site assets.
    sourcemap: "linked",
    loader: { ".wasm": "file" },
    external: ["cloudflare:workers"],
    metafile: true,
    ...(sdkDirectory === undefined
      ? {}
      : {
          alias: { "@madebyentropy/tnl/cloudflare": path.join(sdkDirectory, "cloudflare.js") },
        }),
    define: { KEEPALIVE_RELEASE: JSON.stringify(release) },
  });
  if (Object.keys(edge.metafile.outputs).some((file) => file.endsWith(".wasm")))
    throw new Error("the edge ingress probe must not include tunnel WASM");
  return edge.metafile;
}

export async function preserveEdgeRelease(input: {
  manifest: string;
  assets: string;
  publisherRevision: string;
  output: string;
}) {
  const expected = await parseRelease(JSON.parse(await readFile(input.manifest, "utf8")));
  const actual = await siteRelease(input.assets);
  if (JSON.stringify(actual) !== JSON.stringify(expected))
    throw new Error("pinned site bytes do not match the manifest");
  const wasm = await readFile(path.join(input.assets, WASM_PATH));
  if (publisherBuild(wasm).revision !== input.publisherRevision)
    throw new Error("pinned publisher revision does not match");
  // require a fresh output directory; never replace a prior build or its assets.
  await mkdir(input.output, { mode: 0o700 });
  const site = path.join(input.output, "site");
  await cp(input.assets, site, { recursive: true, errorOnExist: true, force: false });
  if (JSON.stringify(await siteRelease(site)) !== JSON.stringify(expected))
    throw new Error("copied site bytes do not match the manifest");
  // start.html is intentionally outside the manifest but must also stay exact.
  const start = await readFile(path.join(input.assets, "start.html"));
  if (!start.equals(await readFile(path.join(site, "start.html"))))
    throw new Error("copied bootstrap document does not match");
  await writeFile(path.join(input.output, "release.json"), JSON.stringify(expected) + "\n");
  return expected;
}

export async function edgeConfiguration(output: string) {
  const file = path.join(demo, "wrangler.jsonc");
  const { code } = await transform(`export default ${await readFile(file, "utf8")}`, {
    loader: "js",
    format: "esm",
    sourcefile: "wrangler.jsonc",
  });
  const configurationModule: unknown = (
    await import(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`)
  ).default;
  const base = z.record(z.string(), z.unknown()).parse(configurationModule);
  const assets = z.record(z.string(), z.unknown()).parse(base.assets);
  const configuration = {
    ...base,
    main: "worker.mjs",
    assets: { ...assets, directory: "site" },
  };
  const target = path.join(output, "wrangler.json");
  await writeFile(target, JSON.stringify(configuration, null, 2) + "\n", {
    flag: "wx",
    mode: 0o600,
  });
  return target;
}
