import { fileURLToPath } from "node:url";
import type { Plugin as EsbuildPlugin } from "esbuild";
import type { Plugin as VitePlugin } from "vite";
import { first, second } from "../src/peers/host-words.ts";

const source = fileURLToPath(new URL("../src/peers/host-words.ts", import.meta.url));
// keep the exact accepted vocabulary and order. adjacent words share prefixes;
// unpack only when the optional hosting code is loaded.
function pack(words: readonly string[]) {
  let previous = "";
  return words
    .map((word) => {
      let shared = 0;
      while (shared < word.length && word[shared] === previous[shared]) shared++;
      previous = word;
      return shared.toString(36) + word.slice(shared);
    })
    .join(" ");
}
const contents = [
  `function unpack(source) {
    let previous = "";
    return source.split(" ").map(entry =>
      previous = previous.slice(0, parseInt(entry[0], 36)) + entry.slice(1));
  }`,
  `export const first = unpack(${JSON.stringify(pack(first))});`,
  `export const second = unpack(${JSON.stringify(pack(second))});`,
].join("\n");

export const hostWordsVite: VitePlugin = {
  name: "keepalive-host-words",
  load(id) {
    if (id === source) return contents;
    return undefined;
  },
};

export const hostWordsEsbuild: EsbuildPlugin = {
  name: "keepalive-host-words",
  setup(build) {
    build.onLoad({ filter: /[/\\]host-words\.ts$/ }, ({ path }) => {
      if (path === source) return { contents, loader: "js" };
      return undefined;
    });
  },
};
