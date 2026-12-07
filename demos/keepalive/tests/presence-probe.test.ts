import { expect, it, vi } from "vitest";
import { HOST_PARENT } from "../src/peers/host.ts";
import { probePresence } from "./presence-probe.ts";

const host = {
  origin: `https://p-${"a".repeat(26)}.${HOST_PARENT}`,
  publisherID: `pub_${"p".repeat(22)}`,
  runID: `srun_${"r".repeat(22)}`,
  runNumber: "1",
};
const reply = { host, startedAt: 1, tabs: 1, hosts: 1, saturated: false, fallback: [] };
const send = (get: typeof fetch) =>
  probePresence(
    host,
    "00000000-0000-4000-8000-000000000001",
    "a".repeat(64),
    "https://keepthisalive.com",
    new AbortController().signal,
    get,
  );

it("records the exact target and nested network cause without private error text", async () => {
  const socket = Object.assign(new Error("secret socket detail"), { code: "ECONNRESET" });
  const get = vi
    .fn<typeof fetch>()
    .mockRejectedValue(new TypeError("secret fetch URL", { cause: socket }));
  const result = await send(get);
  expect(result).toEqual({
    ok: false,
    reason: "presence.fetch_failed",
    request: { target: host.origin + "/__keepalive/presence", runID: host.runID, stage: "fetch" },
    causes: [{ name: "TypeError" }, { name: "Error", code: "ECONNRESET" }],
  });
  expect(JSON.stringify(result)).not.toContain("secret");
  expect(get).toHaveBeenCalledTimes(1);
});

it.each([
  [new Response(null, { status: 503 }), "status"],
  [new Response("{"), "decode"],
  [Response.json({ host: null }), "validate"],
  [Response.json({ ...reply, host: { ...host, runID: `srun_${"x".repeat(22)}` } }), "run"],
])("distinguishes server, JSON, shape and changed-run failures", async (response, stage) => {
  const get = vi.fn<typeof fetch>().mockResolvedValue(response);
  expect(await send(get)).toMatchObject({
    ok: false,
    reason: `presence.${stage}_failed`,
    request: {
      target: host.origin + "/__keepalive/presence",
      runID: host.runID,
      stage,
      status: response.status,
    },
  });
  expect(get).toHaveBeenCalledTimes(1);
});

it("accepts only a validated reply from the exact publication", async () => {
  const get = vi.fn<typeof fetch>().mockResolvedValue(Response.json(reply));
  expect(await send(get)).toEqual({ ok: true, reason: "synthetic protocol lease" });
});
