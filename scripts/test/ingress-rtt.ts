import { execFile } from "node:child_process";
import { createRequire } from "node:module";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { stdin } from "node:process";
import { promisify } from "node:util";
import { build } from "esbuild";
import { chromium } from "playwright";
import * as z from "zod";

const chunks: Buffer[] = [];
for await (const chunk of stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
const input = z
  .strictObject({
    origin: z.url(),
    address: z.string(),
    directory: z.string(),
    certificate: z.string(),
    spki: z.string(),
  })
  .parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
const directory = await mkdtemp(join(input.directory, "clients-"));
const root = resolve(import.meta.dirname, "../..");
const expected = {
  ingressId: "ingress-fixture",
  ingressRunId: "ir_aaaaaaaaaaaaaaaaaaaaaa",
  region: "aws:us-west-1",
};
const assertion = `
  if (result.url !== ${JSON.stringify(input.origin)} ||
      result.ingressId !== ${JSON.stringify(expected.ingressId)} ||
      result.ingressRunId !== ${JSON.stringify(expected.ingressRunId)} ||
      result.region !== ${JSON.stringify(expected.region)} ||
      !(result.rttMs > 0 && result.rttMs <= 2000) ||
      !Number.isFinite(Date.parse(result.measuredAt))) throw new Error("invalid ingress measurement");
`;
const browserBundle = join(directory, "browser.js");
let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
const server = createServer(async (request, response) => {
  if (request.url === "/browser.js") {
    response.setHeader("Content-Type", "text/javascript");
    response.end(await readFile(browserBundle));
  } else {
    response.setHeader("Content-Type", "text/html");
    response.end('<script type="module" src="/browser.js"></script>');
  }
});
let failure: unknown;
try {
  await build({
    stdin: {
      contents: `
      import {tnl} from "@madebyentropy/tnl/browser";
      try {
        const result = await tnl.ingress({controlUrl: ${JSON.stringify(input.origin)}});
        ${assertion}
        globalThis.ingressTestResult = "ok";
      } catch { globalThis.ingressTestResult = "failed"; }
    `,
      resolveDir: join(root, "packages/ts"),
      loader: "ts",
    },
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: browserBundle,
  });
  await new Promise<void>((done, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", done);
  });
  const address = server.address();
  if (address === null || typeof address === "string")
    throw new Error("fixture listener unavailable");
  browser = await chromium.launch({
    channel: "chrome",
    args: [`--ignore-certificate-errors-spki-list=${input.spki}`],
  });
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${address.port}/`);
  await page.waitForFunction(() => "ingressTestResult" in globalThis, undefined, {
    timeout: 15_000,
  });
  const result: unknown = await page.evaluate(() => Reflect.get(globalThis, "ingressTestResult"));
  if (result !== "ok") throw new Error("browser ingress measurement failed");
  await page.close();

  await build({
    stdin: {
      contents: `
      import {tnl} from "@madebyentropy/tnl/cloudflare";
      export default {async test() {
        const result = await tnl.ingress({controlUrl: ${JSON.stringify(input.origin)}});
        ${assertion}
      }};
    `,
      resolveDir: join(root, "packages/ts"),
      loader: "ts",
    },
    bundle: true,
    format: "esm",
    platform: "browser",
    conditions: ["workerd"],
    external: ["cloudflare:workers"],
    loader: { ".wasm": "file" },
    outfile: join(directory, "worker.js"),
  });
  await writeFile(join(directory, "fixture.pem"), input.certificate);
  await writeFile(
    join(directory, "config.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";
    const config :Workerd.Config = (
      services = [
        (name = "test", worker = (
          modules = [(name = "worker.js", esModule = embed "worker.js")],
          compatibilityDate = "2026-10-31",
          globalOutbound = "origin"
        )),
        (name = "origin", external = (
          address = ${JSON.stringify(input.address)},
          https = (certificateHost = "localhost", tlsOptions = (
            trustBrowserCas = false, trustedCertificates = [embed "fixture.pem"]
          ))
        ))
      ]
    );`,
  );
  const require = createRequire(import.meta.url);
  const manifest = z
    .object({ devDependencies: z.object({ workerd: z.string() }) })
    .parse(JSON.parse(await readFile(join(root, "package.json"), "utf8")));
  const workerd = z
    .object({ default: z.string(), version: z.literal(manifest.devDependencies.workerd) })
    .parse(require("workerd"));
  await promisify(execFile)(workerd.default, ["test", join(directory, "config.capnp")], {
    timeout: 15_000,
    killSignal: "SIGKILL",
    maxBuffer: 1024 * 1024,
  });
} catch (error) {
  failure = error;
}
const cleanup = await Promise.allSettled([
  browser?.close(),
  new Promise<void>((done, reject) => {
    if (!server.listening) {
      done();
      return;
    }
    server.closeAllConnections();
    server.close((error) => (error ? reject(error) : done()));
  }),
]);
await rm(directory, { recursive: true, force: true });
const errors = cleanup.flatMap((result) =>
  result.status === "rejected" ? [result.reason as unknown] : [],
);
if (failure !== undefined || errors.length !== 0)
  throw new AggregateError(
    [...(failure === undefined ? [] : [failure]), ...errors],
    "ingress client conformance failed",
  );
process.stdout.write("ok\n");
