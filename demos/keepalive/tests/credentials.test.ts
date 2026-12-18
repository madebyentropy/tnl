import { afterEach, expect, it, vi } from "vitest";
import { credentials, hosting } from "../src/edge/credentials.ts";
import { READY_HEADER } from "../src/enrollment.ts";
import { HOST_PARENT } from "../src/peers/host.ts";
import { NO_HOST_HEADER } from "../src/network.ts";
import { HOST_TURN_MS, STARTUP_MS } from "../src/policy.ts";

const env = {
  CONTROL_URL: "https://control.test",
  START_HOST: "start.test",
  SITE_ORIGIN: "https://site.test",
  PROJECT: "keepalive/site",
  INSTALLATION_REFERENCE: `setup_${"a".repeat(22)}`,
  AUTHORIZER_ORIGIN: "https://paired.test",
  AUTHORIZER_TOKEN: "s".repeat(43),
};
const releaseID = "a".repeat(64);
const requestID = crypto.randomUUID();
const donor = `https://p-${"a".repeat(12)}.${HOST_PARENT}`;
const start = `https://${env.START_HOST}`;
const registration = JSON.stringify({ assertion: "a".repeat(8000) });
const evidence = { host_key: "public", host_assertion: "one.two.three" };
const empty = () => new Response(null, { status: 503, headers: { [NO_HOST_HEADER]: "1" } });
const call = (
  origin: string,
  bootstrap: boolean,
  peers: (signal: AbortSignal) => Response | Promise<Response> = vi.fn(),
  changes: Record<string, unknown> = {},
  bindings = env,
) =>
  credentials(
    new Request(origin, {
      method: "POST",
      headers: { Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({
        releaseID,
        requestID,
        registration,
        bootstrap,
        renewal: false,
        ...(bootstrap ? {} : { inviter: donor }),
        ...changes,
      }),
    }),
    releaseID,
    bindings,
    peers,
  );
afterEach(() => vi.unstubAllGlobals());

it("checks the invitation before asking the paired host, then renews after donor exit", async () => {
  const fetch = vi
    .fn<typeof globalThis.fetch>()
    .mockResolvedValueOnce(new Response(null, { status: 403 }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json(evidence))
    .mockResolvedValueOnce(Response.json(evidence));
  vi.stubGlobal("fetch", fetch);
  expect(
    (await call(env.SITE_ORIGIN, false, undefined, { inviter: "https://other.test" })).status,
  ).toBe(400);
  expect(
    (await call(env.SITE_ORIGIN, false, undefined, { registration: "x".repeat(16_385) })).status,
  ).toBe(400);
  expect(
    (await call(env.SITE_ORIGIN, false, undefined, { releaseID: "b".repeat(64) })).status,
  ).toBe(400);
  expect((await call("https://other.test", false)).status).toBe(403);
  expect(fetch).not.toHaveBeenCalled();
  expect((await call(env.SITE_ORIGIN, false)).status).toBe(403);
  expect(fetch).toHaveBeenCalledOnce();
  for (const renewal of [false, true]) {
    const response = await call(env.SITE_ORIGIN, false, undefined, { renewal });
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.json()).toEqual(evidence);
    const last = fetch.mock.lastCall;
    if (!last) throw new Error("missing authorization");
    const req = new Request(...last);
    expect(req.url).toBe(`${env.AUTHORIZER_ORIGIN}/authorize`);
    expect(req.headers.get("Authorization")).toBe(`Bearer ${env.AUTHORIZER_TOKEN}`);
    expect(req.redirect).toBe("manual");
    expect(await req.json()).toEqual({
      registration,
      releaseID,
      requestID,
      bootstrap: false,
      renewal,
      origin: env.SITE_ORIGIN,
      inviter: donor,
      durationMS: STARTUP_MS + HOST_TURN_MS,
    });
  }
  expect(fetch).toHaveBeenCalledTimes(4);
  expect(hosting(env)?.config).toEqual({
    controlURL: env.CONTROL_URL,
    siteOrigin: env.SITE_ORIGIN,
    startHost: env.START_HOST,
    project: env.PROJECT,
    reference: env.INSTALLATION_REFERENCE,
  });
});

it("only the restart site can seed, and only when no publisher answers", async () => {
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(Response.json(evidence));
  vi.stubGlobal("fetch", fetch);
  const peers = vi
    .fn<() => Response>()
    .mockReturnValueOnce(new Response("alive"))
    .mockReturnValueOnce(new Response(null, { status: 503 }))
    .mockReturnValueOnce(empty());
  expect((await call(env.SITE_ORIGIN, true, peers)).status).toBe(403);
  expect((await call(start, true, peers)).status).toBe(403);
  expect((await call(start, true, peers)).status).toBe(503);
  expect(fetch).not.toHaveBeenCalled();
  expect((await call(start, true, peers)).status).toBe(200);
  expect(fetch).toHaveBeenCalledOnce();
});

it.each([204, 403, 503])(
  "rechecks the same donor after a 502 (second reply: %s)",
  async (status) => {
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 502 }))
      .mockResolvedValueOnce(new Response(null, { status }))
      .mockResolvedValueOnce(Response.json(evidence));
    vi.stubGlobal("fetch", fetch);
    const reply = await call(env.SITE_ORIGIN, false);
    expect(reply.status).toBe(status === 204 ? 200 : status);
    expect(fetch).toHaveBeenCalledTimes(status === 204 ? 3 : 2);
    for (const [input, init] of fetch.mock.calls.slice(0, 2)) {
      const check = new Request(input, init);
      expect(check.url).toBe(`${donor}/__keepalive/invitation`);
      expect(check.redirect).toBe("manual");
      expect(check.headers.has("Authorization")).toBe(false);
      expect(check.headers.get(READY_HEADER)).toBe(requestID);
      expect(check.headers.get("X-Keepalive-Release")).toBe(releaseID);
    }
  },
);

it.each([
  { AUTHORIZER_TOKEN: "" },
  { AUTHORIZER_ORIGIN: "http://other.test" },
  { AUTHORIZER_ORIGIN: "https://other.test/path" },
  { PROJECT: "project" },
  { INSTALLATION_REFERENCE: "wrong" },
])("rejects invalid hosting settings before discovery", async (changes) => {
  const fetch = vi.fn<typeof globalThis.fetch>();
  const peers = vi.fn<() => Response>();
  vi.stubGlobal("fetch", fetch);
  const response = await call(start, true, peers, {}, { ...env, ...changes });
  expect(response.status).toBe(503);
  expect(await response.text()).toBe("");
  expect(fetch).not.toHaveBeenCalled();
  expect(peers).not.toHaveBeenCalled();
});

it.each([
  [403, () => new Response("private upstream error", { status: 403 })],
  [503, () => Response.redirect("https://other.test")],
  [503, () => Response.json({ ...evidence, private: "secret" })],
  [503, () => Response.json({ host_key: "incomplete" })],
])("does not pass through invalid authorization replies (%s)", async (status, reply) => {
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(reply());
  vi.stubGlobal("fetch", fetch);
  const response = await call(start, true, empty, { renewal: true });
  expect(response.status).toBe(status);
  expect(await response.text()).toBe("");
  expect(fetch).toHaveBeenCalledTimes(1);
});
