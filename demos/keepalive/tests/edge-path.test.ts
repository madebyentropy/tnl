import { expect, test } from "vitest";
import { clientRTT } from "../src/edge/path.ts";

function request(cf: unknown) {
  return Object.assign(new Request("https://keepalive.test"), { cf });
}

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
