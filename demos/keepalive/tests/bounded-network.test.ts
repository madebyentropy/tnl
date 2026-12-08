import { createServer } from "node:http";
import { once } from "node:events";
import { gzipSync } from "node:zlib";
import { afterEach, expect, test } from "vitest";
import { BoundedNetwork, PublisherLoadNetwork, SmokeError } from "./bounded-network.ts";
import { publisherCleanupResponseLimit } from "./publisher-campaign.ts";

const close: (() => void | Promise<void>)[] = [];
afterEach(async () => {
  for (const stop of close.splice(0).reverse()) await stop();
});

async function fixture(body: string | Uint8Array = "fixture", headers = {}) {
  let requests = 0;
  const server = createServer((_request, response) => {
    requests++;
    response.writeHead(200, headers);
    response.end(body);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  close.push(() => {
    server.closeAllConnections();
    return new Promise<void>((resolve) => server.close(() => resolve()));
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing fixture listener");
  const origin = `http://127.0.0.1:${address.port}`;
  const guard = new BoundedNetwork({
    bytes: 1024,
    milliseconds: 5000,
    allow: (url) => url.origin === origin,
    responseLimit: () => 32,
  });
  close.push(() => guard.close());
  return { guard, origin, requests: () => requests };
}

test("counts decoded response and request bytes", async () => {
  const { guard, origin } = await fixture();
  expect(await (await guard.fetch(origin, { method: "POST", body: "post" })).text()).toBe(
    "fixture",
  );
  expect(guard.snapshot()).toMatchObject({
    decodedReceivedBytes: 7,
    decodedSentBytes: 4,
    reservedBytes: 0,
    requests: 1,
  });
});

test("blocks issuance before contacting the server and retains its cause", async () => {
  const { guard, origin, requests } = await fixture();
  await expect(
    guard.fetch(origin + "/v1/services/a/runs/b/certificate-issuances", { method: "POST" }),
  ).rejects.toMatchObject({ code: "smoke.issuance_blocked" });
  expect(requests()).toBe(0);
  expect(guard.snapshot().blockedIssuances).toBe(1);
  expect(guard.lifetime.signal.reason).toBeInstanceOf(SmokeError);
  await expect(guard.fetch(origin)).rejects.toBe(guard.lifetime.signal.reason);
});

test("blocks unapproved origins before fetching", async () => {
  const { guard, requests } = await fixture();
  await expect(guard.fetch("https://example.invalid")).rejects.toMatchObject({
    code: "smoke.origin_blocked",
  });
  expect(requests()).toBe(0);
});

test("caps decompressed response bodies", async () => {
  const body = gzipSync("x".repeat(500));
  const { guard, origin } = await fixture(body, { "Content-Encoding": "gzip" });
  await expect(guard.fetch(origin)).rejects.toMatchObject({
    code: "smoke.response_limit",
  });
  expect(guard.snapshot().decodedReceivedBytes).toBe(33);
  expect(guard.snapshot().reservedBytes).toBe(0);
});

test("does not follow redirects or expose private causes", async () => {
  let requests = 0;
  const guard = new BoundedNetwork({
    bytes: 1024,
    milliseconds: 5000,
    allow: () => true,
    responseLimit: () => 32,
    get: async () => {
      requests++;
      return new Response(null, { status: 302, headers: { Location: "https://unapproved.test" } });
    },
  });
  close.push(() => guard.close());
  await expect(guard.fetch("https://fixture.test")).rejects.toMatchObject({
    code: "smoke.redirect_blocked",
  });
  expect(requests).toBe(1);
  const cause = new Error("private fixture material");
  const failure = new SmokeError("smoke.response_limit", cause);
  expect(failure.cause).toBe(cause);
  expect(failure.message).not.toContain(cause.message);
});

test("releases unused reservations but charges completed work", async () => {
  const { origin } = await fixture();
  const guard = new BoundedNetwork({
    bytes: 40,
    milliseconds: 5000,
    allow: () => true,
    responseLimit: () => 32,
  });
  close.push(() => guard.close());
  await guard.fetch(origin);
  await guard.fetch(origin);
  await expect(guard.fetch(origin)).rejects.toMatchObject({ code: "smoke.byte_limit" });
  expect(guard.snapshot()).toMatchObject({
    decodedReceivedBytes: 14,
    requests: 2,
    reservedBytes: 0,
  });
});

test("reserves concurrent work before network activity", async () => {
  let finish!: (response: Response) => void;
  const guard = new BoundedNetwork({
    bytes: 50,
    milliseconds: 5000,
    allow: () => true,
    responseLimit: () => 32,
    get: () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  });
  close.push(() => guard.close());
  const pending = guard.fetch("https://fixture.test");
  await expect(guard.fetch("https://fixture.test")).rejects.toMatchObject({
    code: "smoke.byte_limit",
  });
  finish(new Response(null, { status: 204 }));
  await pending;
  expect(guard.snapshot().reservedBytes).toBe(0);
});

test("rejects invalid ceilings and expires once without retries", async () => {
  expect(
    () =>
      new BoundedNetwork({
        bytes: 129 * 1024 * 1024,
        milliseconds: 600_000,
        allow: () => true,
        responseLimit: () => 1,
      }),
  ).toThrow(SmokeError);
  const guard = new BoundedNetwork({
    bytes: 10,
    milliseconds: 1,
    allow: () => true,
    responseLimit: () => 1,
  });
  close.push(() => guard.close());
  await once(guard.lifetime.signal, "abort");
  await expect(guard.fetch("https://fixture.test")).rejects.toMatchObject({
    code: "smoke.deadline",
  });
  expect(guard.snapshot().requests).toBe(0);
});

test("publisher load uses its own ceiling and still blocks issuance before network work", async () => {
  let requests = 0;
  const options = {
    bytes: 8 * 1024 ** 3,
    milliseconds: 15 * 60_000,
    allow: () => true,
    responseLimit: () => 32,
    get: async () => {
      requests++;
      return new Response(null, { status: 204 });
    },
  };
  expect(() => new BoundedNetwork(options)).toThrow(SmokeError);
  expect(() => new PublisherLoadNetwork({ ...options, bytes: 16 * 1024 ** 3 + 1 })).toThrow(
    SmokeError,
  );
  expect(() => new PublisherLoadNetwork({ ...options, milliseconds: 60 * 60_000 + 1 })).toThrow(
    SmokeError,
  );
  const guard = new PublisherLoadNetwork(options);
  close.push(() => guard.close());
  await expect(
    guard.fetch("https://fixture.test/v1/services/a/runs/b/certificate-issuances", {
      method: "POST",
    }),
  ).rejects.toMatchObject({ code: "smoke.issuance_blocked" });
  expect(requests).toBe(0);
});

test("cleanup accepts the demo HTML but still bounds decoded responses", async () => {
  const body = "x".repeat(121_330);
  const { origin } = await fixture(gzipSync(body), { "Content-Encoding": "gzip" });
  const guard = new BoundedNetwork({
    bytes: 1024 * 1024,
    milliseconds: 5000,
    allow: (url) => url.origin === origin,
    responseLimit: (url) => publisherCleanupResponseLimit(url, origin),
  });
  close.push(() => guard.close());
  expect(await (await guard.fetch(origin)).text()).toBe(body);
  expect(guard.snapshot().decodedReceivedBytes).toBe(121_330);
  expect(publisherCleanupResponseLimit(new URL("https://control.test"), origin)).toBe(64 * 1024);

  const oversized = await fixture(gzipSync("x".repeat(256 * 1024 + 1)), {
    "Content-Encoding": "gzip",
  });
  const bounded = new BoundedNetwork({
    bytes: 1024 * 1024,
    milliseconds: 5000,
    allow: (url) => url.origin === oversized.origin,
    responseLimit: (url) => publisherCleanupResponseLimit(url, oversized.origin),
  });
  close.push(() => bounded.close());
  await expect(bounded.fetch(oversized.origin)).rejects.toMatchObject({
    code: "smoke.response_limit",
  });
});
