import { afterEach, expect, test, vi } from "vitest";
import { HOST_PARENT } from "../src/peers/host.ts";
import { digest, WASM_PATH, WORKER_PATH } from "../src/release.ts";
import { hostUpdate, type HostUpdate } from "../src/hosting/messages.ts";
import { BOOTSTRAP_TURN_MS } from "../src/policy.ts";
import { CREDENTIALS_PATH, credentialRequest } from "../src/enrollment.ts";

vi.mock("../src/hosting/publish.ts", () => ({ startPublisher: vi.fn() }));

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function verifyWorkerStop(trigger: "stop" | "resume" | "stop_then_expire") {
  vi.resetModules();
  vi.useFakeTimers({
    toFake: ["Date", "setTimeout", "setInterval", "clearTimeout", "clearInterval"],
  });
  vi.spyOn(Math, "random").mockReturnValue(0);
  const events = new EventTarget();
  const hosting = Promise.withResolvers<void>();
  const stopped = Promise.withResolvers<HostUpdate>();
  const drained = Promise.withResolvers<void>();
  const refreshing = Promise.withResolvers<void>();
  const refreshed = Promise.withResolvers<void>();
  let finished = false;
  let exports = 0;
  vi.stubGlobal("addEventListener", events.addEventListener.bind(events));
  vi.stubGlobal("postMessage", (data: unknown) => {
    const update = hostUpdate.parse(data);
    if (update.type === "hosting") hosting.resolve();
    if (update.type === "stopped" || update.type === "failed") {
      finished = true;
      stopped.resolve(update);
    }
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(null, { status: 503 })),
  );
  const host = {
    origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
    publisherID: `pub_${"A".repeat(22)}`,
    runID: `srun_${"A".repeat(22)}`,
    runNumber: "1",
  };
  let application: ((request: Request) => Promise<Response>) | undefined;
  let publicationSignal: AbortSignal | undefined;
  const { startPublisher } = await import("../src/hosting/publish.ts");
  const close = vi.fn(async () => {});
  vi.mocked(startPublisher).mockImplementation(async (_config, _enrollment, handler, signal) => {
    application = handler;
    publicationSignal = signal;
    return {
      host,
      close,
      wait: () => drained.promise,
      exportCertificate: async () => {
        if (++exports > 1) {
          refreshing.resolve();
          await refreshed.promise;
        }
        return {
          certificate: {
            certificatePEM: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
            privateKeyPEM: "fixture key",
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
  const release = {
    id: await digest(new TextEncoder().encode(JSON.stringify(assets))),
    assets,
  };
  const files = new Map(assets.map(({ path }) => [path, new TextEncoder().encode("ok").buffer]));
  const stop = () => events.dispatchEvent(new MessageEvent("message", { data: { type: "stop" } }));
  await import("../src/hosting/worker.ts");
  try {
    events.dispatchEvent(
      new MessageEvent("message", {
        data: {
          type: "start",
          release,
          files,
          config: {
            controlURL: "https://control.tnl.dev",
            project: "team/site",
            reference: `setup_${"A".repeat(22)}`,
            siteOrigin: "https://keepthisalive.com",
            startHost: "start.keepthisalive.com",
          },
          requestID: crypto.randomUUID(),
          bootstrap: true,
          startupEndsAt: Date.now() + 60_000,
          name: "quiet-pine",
          pageOrigin: "https://start.keepthisalive.com",
        },
      }),
    );
    await Promise.race([
      hosting.promise,
      stopped.promise.then(() => {
        throw new Error("worker stopped before hosting");
      }),
    ]);
    if (trigger === "stop") {
      const authorize = vi.mocked(startPublisher).mock.calls[0]?.[1];
      if (!authorize) throw new Error("missing browser authorizer");
      const evidence = { host_key: "public", host_assertion: "one.two.three" };
      const attempts: string[] = [];
      const fetch = vi.fn<typeof globalThis.fetch>(async (url, init) => {
        expect(new URL(String(url)).pathname).toBe(CREDENTIALS_PATH);
        attempts.push(String(init?.body));
        if (attempts.length === 1) throw new TypeError("lost reply");
        if (attempts.length === 3) return new Response(null, { status: 503 });
        if (attempts.length === 5) return new Response(null, { status: 403 });
        return Response.json(evidence);
      });
      vi.stubGlobal("fetch", fetch);
      const signal = new AbortController().signal;
      for (const registration of ["start", "renew"]) {
        const reply = authorize(registration, signal);
        await vi.advanceTimersByTimeAsync(500);
        expect(await reply).toBe(JSON.stringify(evidence));
      }
      await expect(authorize("denied", signal)).rejects.toMatchObject({
        diagnostic: { stage: "enrollment", reason: "http" },
      });
      expect(fetch).toHaveBeenCalledTimes(5);
      expect(attempts[0]).toEqual(attempts[1]);
      expect(attempts[2]).toEqual(attempts[3]);
      const bodies = attempts.map((body) => credentialRequest.parse(JSON.parse(body)));
      expect(bodies.map((body) => body.renewal)).toEqual([false, false, true, true, true]);
      expect(new Set(bodies.map((body) => body.requestID)).size).toBe(1);
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => new Response(null, { status: 503 })),
      );
    }
    await vi.advanceTimersByTimeAsync(34_000);
    await refreshing.promise;
    if (application === undefined) throw new Error("missing publisher application");
    if (trigger === "resume") vi.setSystemTime(Date.now() + BOOTSTRAP_TURN_MS);
    else {
      stop();
      if (trigger === "stop_then_expire") vi.setSystemTime(Date.now() + BOOTSTRAP_TURN_MS);
    }
    // only the real publisher admits work; this models its callback reaching
    // the application after admission but before joined drain.
    const response = await application(new Request(host.origin + "/index.html"));
    expect(publicationSignal?.aborted).toBe(true);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("ok");
    drained.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(finished).toBe(false);
    expect(close).not.toHaveBeenCalled();
    refreshed.resolve();
    expect(await stopped.promise).toMatchObject({
      type: "stopped",
      expired: trigger === "resume",
      reason: trigger === "resume" ? "expired" : "stopped",
    });
    expect(close).toHaveBeenCalledOnce();
  } finally {
    stop();
    drained.resolve();
    refreshed.resolve();
    await stopped.promise;
  }
}

test.each(["stop", "resume", "stop_then_expire"] as const)(
  "the hosting worker drains and joins on %s without extending its turn",
  verifyWorkerStop,
);
