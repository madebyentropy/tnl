import { afterEach, expect, test, vi } from "vitest";
import { CONFIG_PATH } from "../src/enrollment.ts";
import { RELEASE_PATH, digest } from "../src/release.ts";
import { PEERS_PATH } from "../src/peers/host.ts";

vi.mock("@madebyentropy/tnl/cloudflare", () => ({
  tnl: {
    ingress: vi.fn(async () => {
      throw new Error("unexpected ingress probe");
    }),
  },
}));

const release = { id: "a".repeat(64), assets: [] };
const env = {
  SITE_ORIGIN: "https://keepthisalive.com",
  START_HOST: "start.keepthisalive.com",
  CONTROL_URL: "https://control.tnl.dev",
  TEAM_ID: "",
  PROJECT_KEY: "",
  DEPLOYMENT_ID: "",
  ASSETS: { fetch: vi.fn<typeof fetch>() },
};

async function worker() {
  vi.stubGlobal("KEEPALIVE_RELEASE", release);
  return (await import("../src/edge/worker.ts")).default;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test.each([
  ["keepthisalive.com", "GET", "/index.html?test=1&next=%2Ffoo"],
  ["start.keepthisalive.com", "POST", `${CONFIG_PATH}?test=1`],
] as const)("redirects HTTP on %s before serving the route", async (host, method, path) => {
  const app = await worker();
  const response = await app.request(`http://${host}${path}`, { method }, env);
  expect(response.status).toBe(308);
  expect(response.headers.get("location")).toBe(`https://${host}${path}`);
  expect(env.ASSETS.fetch).not.toHaveBeenCalled();
});

test.each([
  "https://keepthisalive.com",
  "https://start.keepthisalive.com",
  "http://localhost:8787",
])("keeps normal route handling at %s", async (origin) => {
  const app = await worker();
  const response = await app.request(origin + RELEASE_PATH, undefined, env);
  expect(response.status).toBe(200);
  expect(response.headers.get("location")).toBeNull();
  expect(await response.json()).toEqual(release);
});

test("emits an indexable read object without copying private request fields", async () => {
  vi.resetModules();
  const bytes = new TextEncoder().encode("export {};");
  const requestID = crypto.randomUUID();
  vi.stubGlobal("KEEPALIVE_RELEASE", {
    ...release,
    assets: [{ path: "/app.js", size: bytes.length, sha256: await digest(bytes) }],
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) =>
      new URL(String(input)).pathname === PEERS_PATH
        ? new Response(null, { status: 503 })
        : new Response(bytes),
    ),
  );
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const app = (await import("../src/edge/worker.ts")).default;
  const retained: Promise<unknown>[] = [];
  const response = await app.request(
    "https://keepthisalive.com/app.js",
    {
      headers: {
        "X-Keepalive-Request": requestID,
        "CF-Ray": "a60235872cf36cfe-IAD",
        Authorization: "Bearer private credential",
        Cookie: "private visitor identity",
      },
    },
    env,
    {
      props: {},
      waitUntil: (work) => retained.push(work),
      passThroughOnException() {},
    },
  );
  await Promise.all(retained);
  expect(response.status).toBe(200);
  expect(await response.text()).toBe("export {};");
  expect(log).toHaveBeenCalledTimes(2);
  expect(log.mock.calls[0]?.[0]).toMatchObject({
    event: "keepalive_attempt_start",
    requestID,
    releaseID: release.id,
    attempt: 1,
    requestedOrigin: "https://site.prod.hosts.keepthisalive.com",
    requestedRunID: null,
    path: "/app.js",
  });
  expect(log.mock.calls[1]?.[0]).toMatchObject({
    event: "keepalive_read",
    requestID,
    releaseID: release.id,
    rayID: "a60235872cf36cfe-IAD",
    edgeColo: "IAD",
    path: "/app.js",
    status: 200,
  });
  expect(JSON.stringify(log.mock.calls)).not.toContain("private");
});
