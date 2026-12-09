import { expect, test } from "vitest";
import { canceledBy, hostingFailure, safeCauses } from "../src/diagnostics.ts";
import { HTTPFailure } from "../src/network.ts";
import { hostUpdate } from "../src/hosting/messages.ts";

test("diagnostics preserve causes locally but serialize only bounded approved facts", () => {
  const cause = Object.assign(new Error("secret token"), { code: "ECONNRESET", url: "secret URL" });
  const failure = hostingFailure("serving", new TypeError("secret", { cause }));
  expect(failure.code).toBe("keepalive.hosting_failed");
  expect(failure.retryable).toBe(true);
  expect(failure.cause).toBeInstanceOf(TypeError);
  expect(failure.diagnostic).toEqual({
    stage: "serving",
    reason: "transport",
    causes: [{ name: "TypeError" }, { name: "Error", code: "ECONNRESET" }],
  });
  expect(JSON.stringify(failure.diagnostic)).not.toContain("secret");
  expect(hostingFailure("stop", cause, "canceled").retryable).toBe(false);
  expect(hostingFailure("publisher_close", cause, "cleanup").retryable).toBe(false);
  expect(hostingFailure("enrollment", new HTTPFailure(403)).retryable).toBe(false);
  expect(hostingFailure("enrollment", new HTTPFailure(503)).retryable).toBe(true);
  expect(hostingFailure("enrollment", new HTTPFailure(429, "secret")).diagnostic).toMatchObject({
    stage: "enrollment",
    reason: "http",
    status: 429,
  });
  expect(
    hostUpdate.safeParse({
      type: "failed",
      diagnostic: hostingFailure("enrollment", new HTTPFailure(0)).diagnostic,
    }).success,
  ).toBe(true);
  const cycle = new Error("secret");
  cycle.cause = cycle;
  expect(safeCauses(cycle)).toEqual([{ name: "Error" }]);
  expect(
    safeCauses(new AggregateError(Array(100).fill(cause), "secret")).length,
  ).toBeLessThanOrEqual(4);
  expect(
    safeCauses(Object.assign(new Error("secret"), { name: "secret", code: "secret" })),
  ).toEqual([{ name: "unknown" }]);
});

test("cancellation cannot hide an independent operation or cleanup error", () => {
  const lifetime = new AbortController();
  const failure = new Error("independent");
  expect(canceledBy(failure, lifetime.signal)).toBe(false);
  lifetime.abort();
  expect(canceledBy(lifetime.signal.reason, lifetime.signal)).toBe(true);
  expect(canceledBy(new Error("wrapped", { cause: lifetime.signal.reason }), lifetime.signal)).toBe(
    true,
  );
  expect(canceledBy(new AggregateError([lifetime.signal.reason, failure]), lifetime.signal)).toBe(
    false,
  );
  const sdkCleanup = Object.assign(new Error("secret", { cause: lifetime.signal.reason }), {
    name: "TnlError",
    code: "sdk.cleanup_failed",
    errors: [lifetime.signal.reason, failure],
  });
  expect(canceledBy(sdkCleanup, lifetime.signal)).toBe(false);
  expect(safeCauses(sdkCleanup)).toEqual([
    { name: "TnlError", code: "sdk.cleanup_failed" },
    { name: "AbortError" },
    { name: "Error" },
  ]);
  expect(canceledBy(failure, lifetime.signal)).toBe(false);
});

test("old terminal messages remain valid, with bounded optional diagnostics", () => {
  expect(hostUpdate.parse({ type: "failed" })).toEqual({ type: "failed" });
  expect(hostUpdate.parse({ type: "stopped", expired: true, requests: 1 })).toEqual({
    type: "stopped",
    expired: true,
    requests: 1,
  });
  const diagnostic = hostingFailure("worker", undefined, "worker_crash").diagnostic;
  expect(hostUpdate.safeParse({ type: "failed", diagnostic }).success).toBe(true);
  expect(
    hostUpdate.safeParse({ type: "failed", diagnostic: { ...diagnostic, message: "secret" } })
      .success,
  ).toBe(false);
  expect(
    hostUpdate.safeParse({
      type: "failed",
      diagnostic: { ...diagnostic, causes: Array(5).fill({ name: "Error" }) },
    }).success,
  ).toBe(false);
});
