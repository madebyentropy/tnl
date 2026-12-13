import { build } from "esbuild";
import { expect, test } from "vitest";
import { hostWordsEsbuild } from "../scripts/host-words.ts";
import { first, second } from "../src/peers/host-words.ts";

test("the compact hosting vocabulary preserves every accepted word and its position", async () => {
  const result = await build({
    entryPoints: [new URL("../src/peers/host-words.ts", import.meta.url).pathname],
    bundle: true,
    format: "esm",
    minify: true,
    write: false,
    plugins: [hostWordsEsbuild],
  });
  const code = result.outputFiles[0]?.contents;
  if (code === undefined) throw new Error("missing vocabulary build");
  const actual: unknown = await import(
    `data:text/javascript;base64,${Buffer.from(code).toString("base64")}`
  );
  expect(actual).toMatchObject({ first, second });
});
