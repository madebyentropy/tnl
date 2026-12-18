import { expect, test, vi } from "vitest";
import {
  clientRTT,
  edgeColo,
  edgeRayID,
  ingressObserver,
  matchingIngressTiming,
} from "../src/edge/path.ts";
import { observePath } from "../src/path.ts";
import type { IngressMeasurement } from "@madebyentropy/tnl";

function request(cf: unknown) {
  return Object.assign(new Request("https://keepalive.test"), { cf });
}

test("retains only bounded Cloudflare ray identifiers", () => {
  for (const ray of ["a60235872cf36cfe", "a60235872cf36cfe-IAD"])
    expect(edgeRayID(new Request("https://keepalive.test", { headers: { "CF-Ray": ray } }))).toBe(
      ray,
    );
  for (const ray of ["", "private value", "a60235872cf36cfe-extra", "a".repeat(128)])
    expect(
      edgeRayID(new Request("https://keepalive.test", { headers: { "CF-Ray": ray } })),
    ).toBeNull();
  expect(edgeRayID(request({ colo: "SJC" }))).toBeNull();
});

test("uses the worker's colo metadata without a CF-Ray header or suffix", () => {
  expect(edgeColo(request({ colo: "SJC" }))).toBe("SJC");
  const incoming = Object.assign(
    new Request("https://keepalive.test", { headers: { "CF-Ray": "abc" } }),
    { cf: { colo: "LAX" } },
  );
  expect(edgeColo(incoming)).toBe("LAX");
  incoming.headers.set("CF-Ray", "abc-IAD");
  expect(edgeColo(incoming)).toBe("LAX");
});

test.each([undefined, null, "SJC", {}, { colo: "" }, { colo: "sjc" }, { colo: "<script>" }])(
  "keeps invalid or missing colo metadata unknown: %j",
  (cf) => {
    expect(edgeColo(request(cf))).toBeNull();
    const incoming = Object.assign(
      new Request("https://keepalive.test", { headers: { "CF-Ray": "abc-SJC" } }),
      { cf },
    );
    expect(edgeColo(incoming)).toBe("SJC");
    incoming.headers.set("CF-Ray", "untrusted");
    expect(edgeColo(incoming)).toBeNull();
  },
);

test.each(["HTTP/1.0", "HTTP/1.1", "HTTP/2"])(
  "uses Cloudflare's incoming TCP estimate for %s",
  (httpProtocol) => {
    expect(clientRTT(request({ httpProtocol, clientTcpRtt: 12.25, clientQuicRtt: 99 }))).toBe(
      12.25,
    );
  },
);

test("uses Cloudflare's incoming QUIC estimate for HTTP/3", () => {
  expect(
    clientRTT(request({ httpProtocol: "HTTP/3", clientTcpRtt: 99, clientQuicRtt: 8.25 })),
  ).toBe(8.25);
  expect(clientRTT(request({ httpProtocol: "HTTP/3", clientTcpRtt: 99 }))).toBeNull();
  expect(clientRTT(request({ httpProtocol: "HTTP/2", clientQuicRtt: 99 }))).toBeNull();
});

test.each([undefined, null, 0, -1, "12", NaN, Infinity, 60_001])(
  "keeps unavailable or invalid connection RTT %s unknown",
  (value) => {
    for (const httpProtocol of ["HTTP/2", "HTTP/3"])
      expect(
        clientRTT(request({ httpProtocol, clientTcpRtt: value, clientQuicRtt: value })),
      ).toBeNull();
  },
);

test("does not infer a connection estimate from headers or unknown protocols", () => {
  const forged = new Request("https://keepalive.test", {
    headers: { clientTcpRtt: "10", "CF-Client-TCP-RTT": "10" },
  });
  expect(clientRTT(forged)).toBeNull();
  for (const cf of [
    undefined,
    null,
    "12",
    {},
    { clientTcpRtt: 12 },
    { httpProtocol: "HTTP/9", clientTcpRtt: 12, clientQuicRtt: 8 },
  ])
    expect(clientRTT(request(cf))).toBeNull();
});

const measurement = (): IngressMeasurement => ({
  url: "https://ingress.example.test",
  region: null,
  rttMs: 21.25,
  ingressId: "ingress-east",
  ingressRunId: `ir_${"a".repeat(22)}`,
  measuredAt: new Date().toISOString(),
});

test("attaches only a fresh matching ingress process and run", () => {
  const sample = measurement();
  const now = Date.parse(sample.measuredAt);
  const path = observePath(new Headers(), "", "", "");
  const matching = { ...path, ingressId: sample.ingressId, ingressRunId: sample.ingressRunId };
  expect(matchingIngressTiming(matching, sample, now)).toEqual({
    ingressRTTMs: 21.25,
    ingressRTTObservedAt: sample.measuredAt,
    ingressRTTExpiresAt: new Date(now + 15_000).toISOString(),
  });
  expect(matchingIngressTiming(path, sample, now)).toEqual({});
  expect(matchingIngressTiming({ ...matching, ingressId: "other" }, sample, now)).toEqual({});
  expect(
    matchingIngressTiming({ ...matching, ingressRunId: `ir_${"b".repeat(22)}` }, sample, now),
  ).toEqual({});
  expect(matchingIngressTiming(matching, sample, now + 14_999).ingressRTTMs).toBe(21.25);
  expect(matchingIngressTiming(matching, sample, now + 15_000)).toEqual({});
  expect(matchingIngressTiming(matching, sample, now - 5_000).ingressRTTMs).toBe(21.25);
  expect(matchingIngressTiming(matching, sample, now - 5_001)).toEqual({});
});

test("shares completed samples but not request-owned probes", async () => {
  const pending = Promise.withResolvers<IngressMeasurement>();
  const measure = vi.fn(async () => pending.promise);
  const observe = ingressObserver(measure);
  const first = observe(new AbortController().signal);
  expect(await observe(new AbortController().signal)).toBeUndefined();
  expect(measure).toHaveBeenCalledTimes(1);
  const sample = measurement();
  pending.resolve(sample);
  expect(await first).toBe(sample);
  expect(await observe(new AbortController().signal)).toBe(sample);
  expect(measure).toHaveBeenCalledTimes(1);
});

test("joins canceled measurement cleanup before finishing its observation", async () => {
  const pending = Promise.withResolvers<IngressMeasurement>();
  let signal: AbortSignal | undefined;
  const observe = ingressObserver(async (options) => {
    signal = options.signal;
    return pending.promise;
  });
  const controller = new AbortController();
  let finished = false;
  const work = observe(controller.signal).finally(() => {
    finished = true;
  });
  controller.abort();
  expect(signal?.aborted).toBe(true);
  await Promise.resolve();
  expect(finished).toBe(false);
  pending.reject(new Error("closed"));
  expect(await work).toBeUndefined();
});
