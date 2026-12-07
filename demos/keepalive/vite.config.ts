import { resolve } from "node:path";
import { defineConfig } from "vite";
import { hostWordsVite } from "./scripts/host-words.ts";
import solid from "vite-plugin-solid";

export default defineConfig({
  root: resolve(import.meta.dirname, "src/page"),
  server: { host: "127.0.0.1" },
  plugins: [solid(), hostWordsVite],
  build: {
    outDir: resolve(import.meta.dirname, "dist/site"),
    emptyOutDir: true,
    modulePreload: false,
    rolldownOptions: {
      output: {
        // keep the static reader graph together. extra lazy panels must not
        // split its compression dictionary or pull optional code into startup.
        codeSplitting: {
          groups: [
            {
              name: (id, context) => {
                const seen = new Set<string>();
                const reader = (module: string): boolean => {
                  if (module.endsWith("/src/page/app.tsx")) return true;
                  if (seen.has(module)) return false;
                  seen.add(module);
                  return context.getModuleInfo(module)?.importers.some(reader) ?? false;
                };
                return reader(id) ? "app" : undefined;
              },
              includeDependenciesRecursively: false,
            },
          ],
        },
        entryFileNames: "entry.js",
        chunkFileNames: (chunk) => (chunk.name === "app" ? "app.js" : "chunks/chunk-[hash].js"),
        hashCharacters: "hex",
        assetFileNames: "[name][extname]",
      },
    },
  },
});
