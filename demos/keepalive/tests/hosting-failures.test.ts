import { afterEach, expect, test, vi } from "vitest";
import { HOST_PARENT } from "../src/peers/host.ts";
import { digest, WASM_PATH, WORKER_PATH } from "../src/release.ts";
import { hostUpdate, type HostUpdate } from "../src/hosting/messages.ts";

vi.mock("../src/hosting/publish.ts", () => ({ startPublisher: vi.fn() }));

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test.each(["publisher_start", "enrollment", "certificate", "startup"] as const)(
  "retains the startup failure at %s",
  async (stage) => {
    const fixture = await workerFixture(stage);
    const terminal = await fixture.stopped;
    expect(terminal).toMatchObject({
      type: "failed",
      diagnostic: {
        stage,
        reason:
          stage === "enrollment" ? "http" : stage === "startup" ? "startup_deadline" : "unexpected",
      },
    });
    if (terminal.type === "failed") expect(JSON.stringify(terminal)).not.toContain("secret");
  },
);

test.each(["ended", "failed", "canceled", "raced_cleanup"] as const)(
  "distinguishes serving termination: %s",
  async (mode) => {
    const fixture = await workerFixture("serving", mode === "raced_cleanup");
    await fixture.hosting;
    if (mode === "canceled" || mode === "raced_cleanup") fixture.stop();
    if (mode === "failed" || mode === "raced_cleanup")
      fixture.wait.reject(
        Object.assign(new Error("secret publisher failure"), { code: "ECONNRESET" }),
      );
    else fixture.wait.resolve();
    const terminal = await fixture.stopped;
    if (mode === "canceled")
      expect(terminal).toMatchObject({ type: "stopped", expired: false, reason: "stopped" });
    else {
      expect(terminal).toMatchObject({
        type: "failed",
        diagnostic: {
          stage: "serving",
          reason: mode === "ended" ? "publisher_ended" : "transport",
        },
      });
      if (mode === "raced_cleanup")
        expect(terminal).toMatchObject({
          cleanup: [{ stage: "publisher_close", reason: "cleanup" }],
          stopIntent: { reason: "stopped", at: expect.any(Number) },
        });
    }
    expect(fixture.close).toHaveBeenCalledOnce();
  },
);

async function workerFixture(
  stage: "publisher_start" | "enrollment" | "certificate" | "startup" | "serving",
  cleanupFails = false,
) {
  vi.resetModules();
  vi.useFakeTimers({
    toFake: ["Date", "setTimeout", "setInterval", "clearTimeout", "clearInterval"],
  });
  const events = new EventTarget();
  const hosting = Promise.withResolvers<void>();
  const stopped = Promise.withResolvers<HostUpdate>();
  const wait = Promise.withResolvers<void>();
  // the worker attaches its wait after the first hosting update.
  void wait.promise.catch(() => {});
  vi.stubGlobal("addEventListener", events.addEventListener.bind(events));
  vi.stubGlobal("postMessage", (data: unknown) => {
    const update = hostUpdate.parse(data);
    if (update.type === "hosting") hosting.resolve();
    if (update.type === "stopped" || update.type === "failed") stopped.resolve(update);
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(null, { status: 403 })),
  );
  const host = {
    origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
    publisherID: `pub_${"A".repeat(22)}`,
    runID: `srun_${"A".repeat(22)}`,
    runNumber: "1",
  };
  const { startPublisher } = await import("../src/hosting/publish.ts");
  const close = vi.fn(async () => {
    if (cleanupFails) throw new Error("secret cleanup");
  });
  vi.mocked(startPublisher).mockImplementation(async (_config, authorize, _handler, signal) => {
    if (stage === "publisher_start") throw new Error("secret startup");
    if (stage === "enrollment") {
      try {
        await authorize("signed registration", signal);
      } catch (cause) {
        throw new Error("secret SDK wrapper", { cause });
      }
    }
    return {
      host,
      close,
      wait: () => wait.promise,
      exportCertificate: async () => {
        if (stage === "certificate") throw new Error("secret certificate");
        return {
          certificate: {
            certificatePEM: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
            privateKeyPEM: "secret key",
          },
          expiresAt: Date.now() + 86_400_000,
        };
      },
    };
  });
  const assets = await Promise.all(
    ["/index.html", WORKER_PATH, WASM_PATH].map(async (path) => ({
      path,
      size: 2,
      sha256: await digest(new TextEncoder().encode("ok")),
    })),
  );
  const release = { id: await digest(new TextEncoder().encode(JSON.stringify(assets))), assets };
  await import("../src/hosting/worker.ts");
  const stop = () => events.dispatchEvent(new MessageEvent("message", { data: { type: "stop" } }));
  events.dispatchEvent(
    new MessageEvent("message", {
      data: {
        type: "start",
        release,
        files: new Map(assets.map(({ path }) => [path, new TextEncoder().encode("ok").buffer])),
        config: {
          controlURL: "https://control.tnl.dev",
          project: "team/site",
          reference: `setup_${"A".repeat(22)}`,
          siteOrigin: "https://keepthisalive.com",
          startHost: "start.keepthisalive.com",
        },
        requestID: crypto.randomUUID(),
        bootstrap: true,
        startupEndsAt: Date.now() + (stage === "startup" ? -1 : 60_000),
        name: "quiet-pine",
        pageOrigin: "https://start.keepthisalive.com",
      },
    }),
  );
  return { hosting: hosting.promise, stopped: stopped.promise, wait, stop, close };
}
