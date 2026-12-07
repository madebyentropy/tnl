import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { chromium } from "playwright";
import { BoundedNetwork, SmokeError } from "./bounded-network.ts";
import { stopTurn } from "./browser-samples.ts";

// prove the guard sees dedicated-worker fetches before it protects a live
// publisher. this fixture never contacts control, a CA, or a public origin.
const launchingAt = performance.now();
const browser = await chromium.launch({ channel: "chrome", headless: true });
console.log(
  JSON.stringify({ event: "fixture_browser_ready", startupMs: performance.now() - launchingAt }),
);
let issuanceRequests = 0;
const server = createServer((request, response) => {
  if (request.url?.includes("/certificate-issuances")) issuanceRequests++;
  response.writeHead(200, { "Content-Type": "text/html" });
  response.end("<!doctype html><title>guard fixture</title>");
});
let network: BoundedNetwork | undefined;
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  const origin = `http://127.0.0.1:${address.port}`;
  // start the request deadline after the cold browser launch, not before it.
  // production still counts browser startup inside its full session deadline.
  network = new BoundedNetwork({
    bytes: 1 << 20,
    milliseconds: 10_000,
    allow: (url) => url.origin === origin,
    responseLimit: () => 1024,
  });
  const context = await browser.newContext({ serviceWorkers: "block" });
  await network.attach(context);
  const page = await context.newPage();
  await page.goto(origin);
  const result = await page.evaluate(async () => {
    const source = `
      fetch(${JSON.stringify(location.origin + "/v1/services/exact/runs/exact/certificate-issuances")}, {method: "POST"})
        .then(() => postMessage("unexpected success"))
        .catch(() => postMessage("blocked"));
    `;
    const worker = new Worker(URL.createObjectURL(new Blob([source], { type: "text/javascript" })));
    try {
      return await new Promise<string>((resolve, reject) => {
        worker.onmessage = (event) => resolve(String(event.data));
        worker.onerror = () => reject(new Error("worker fixture failed"));
      });
    } finally {
      worker.terminate();
    }
  });
  assert.equal(result, "blocked");
  assert.equal(issuanceRequests, 0);
  assert.equal(network.snapshot().blockedIssuances, 1);
  console.log(JSON.stringify({ event: "worker_issuance_guard_passed", ...network.snapshot() }));
  for (const outcome of ["stopped", "failed"]) {
    await page.setContent("<button>stop</button>");
    await page.evaluate((outcome) => {
      performance.clearMarks("keepalive ended");
      document.querySelector("button")?.addEventListener("click", () => {
        performance.mark("keepalive ended", { detail: outcome });
        document.body.innerHTML = "<button>volunteer again</button>";
      });
    }, outcome);
    if (outcome === "stopped") await stopTurn(page);
    else await assert.rejects(stopTurn(page), { message: /browser did not stop its turn cleanly/ });
  }
  console.log(JSON.stringify({ event: "volunteer_stop_observation_passed" }));
} catch (cause) {
  const reason: unknown = network?.lifetime.signal.reason;
  console.error(
    JSON.stringify({
      event: "guard_fixture_failed",
      code: reason instanceof SmokeError ? reason.code : null,
      budget: network?.snapshot(),
    }),
  );
  throw cause;
} finally {
  network?.close();
  await browser.close();
  await network?.join();
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
}
